package install

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	appconfig "github.com/komari-monitor/komari/pkg/config"
	logger "github.com/komari-monitor/komari/utils/log"
	"github.com/komari-monitor/komari/web/api"
	"github.com/komari-monitor/komari/web/backup"
	"github.com/komari-monitor/komari/web/security"
	"gorm.io/gorm"
)

const (
	PagePath               = "/install"
	APIPath                = "/api/install"
	TokenHeader            = "X-Install-Token"
	TokenEnvKey            = "KOMARI_INSTALL_TOKEN"
	MinTokenLength         = 16
	maxFailedTokenAttempts = 5
	tokenLockoutWindow     = 10 * time.Minute
	maxTrackedTokenIPs     = 1024
)

type Status struct {
	State         string `json:"state"`
	Required      bool   `json:"required"`
	TokenRequired bool   `json:"token_required"`
}

type completeRequest struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	Sitename    string `json:"sitename"`
	Description string `json:"description"`
	MetricDSN   string `json:"metric_dsn"`
}

type tokenAttempt struct {
	count   int
	expires time.Time
}

type Controller struct {
	db        *gorm.DB
	token     string
	active    atomic.Bool
	mu        sync.Mutex
	state     string
	done      chan struct{}
	attemptMu sync.Mutex
	attempts  map[string]tokenAttempt
}

func resolveInstallToken() string {
	if configured := strings.TrimSpace(os.Getenv(TokenEnvKey)); configured != "" {
		if len(configured) >= MinTokenLength {
			return configured
		}
		logger.Warnf("install", "%s is shorter than %d characters; ignoring weak token and generating a random one", TokenEnvKey, MinTokenLength)
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic(fmt.Sprintf("generate install token: %v", err))
	}
	return hex.EncodeToString(raw[:])
}

func NewController(db *gorm.DB) *Controller {
	return &Controller{
		db:       db,
		token:    resolveInstallToken(),
		state:    "ready",
		done:     make(chan struct{}),
		attempts: make(map[string]tokenAttempt),
	}
}

// Token returns the bootstrap token required by mutating first-run endpoints.
func (c *Controller) Token() string { return c.token }

func (c *Controller) Activate() { c.active.Store(true) }

func (c *Controller) Deactivate() { c.active.Store(false) }

func (c *Controller) Done() <-chan struct{} { return c.done }

func (c *Controller) Register(r *gin.Engine) {
	g := r.Group(APIPath, c.requireActive)
	g.GET("/status", c.status)
	g.POST("/complete", c.requireToken, c.complete)
	g.POST("/restore", c.requireToken, c.restore)
}

// RegisterCompleted exposes only the terminal installation state on a normal
// running instance. Mutating installation endpoints remain permanently closed.
func RegisterCompleted(r *gin.Engine) {
	g := r.Group(APIPath)
	g.GET("/status", func(ctx *gin.Context) {
		api.RespondSuccess(ctx, Status{State: "completed", Required: false})
	})
	reject := func(ctx *gin.Context) {
		api.RespondError(ctx, http.StatusConflict, "installation is already completed")
	}
	g.POST("/complete", reject)
	g.POST("/restore", reject)
}

func (c *Controller) requireActive(ctx *gin.Context) {
	if !c.active.Load() {
		ctx.AbortWithStatus(http.StatusNotFound)
		return
	}
	ctx.Next()
}

func (c *Controller) requireToken(ctx *gin.Context) {
	ip := security.AuthSourceIP(ctx)
	now := time.Now()
	c.attemptMu.Lock()
	for k, v := range c.attempts {
		if !now.Before(v.expires) {
			delete(c.attempts, k)
		}
	}
	if entry, ok := c.attempts[ip]; ok && entry.count >= maxFailedTokenAttempts {
		c.attemptMu.Unlock()
		api.RespondError(ctx, http.StatusTooManyRequests, "Too many failed installation token attempts")
		ctx.Abort()
		return
	}
	c.attemptMu.Unlock()

	provided := strings.TrimSpace(ctx.GetHeader(TokenHeader))
	if provided == "" || subtle.ConstantTimeCompare([]byte(provided), []byte(c.token)) != 1 {
		c.attemptMu.Lock()
		if entry, ok := c.attempts[ip]; ok {
			entry.count++
			c.attempts[ip] = entry
		} else if len(c.attempts) < maxTrackedTokenIPs {
			c.attempts[ip] = tokenAttempt{count: 1, expires: now.Add(tokenLockoutWindow)}
		}
		c.attemptMu.Unlock()
		api.RespondError(ctx, http.StatusUnauthorized, "Invalid or missing installation token")
		ctx.Abort()
		return
	}
	c.attemptMu.Lock()
	delete(c.attempts, ip)
	c.attemptMu.Unlock()
	ctx.Next()
}

func (c *Controller) status(ctx *gin.Context) {
	c.mu.Lock()
	state := c.state
	c.mu.Unlock()
	api.RespondSuccess(ctx, Status{State: state, Required: state != "completed", TokenRequired: true})
}

// restore stages a verified backup before the guide creates any new data.
func (c *Controller) restore(ctx *gin.Context) {
	restoreLock, status, err := backup.StageHTTPUpload(ctx.Writer, ctx.Request)
	if err != nil {
		api.RespondError(ctx, status, err.Error())
		return
	}
	backup.MarkRestartPending()

	api.RespondSuccessMessage(ctx, "backup uploaded; server is shutting down cleanly to restore on startup", gin.H{
		"restart_required":    true,
		"manual_restart_note": "If running outside a container or process supervisor, restart Komari manually after shutdown completes.",
	})
	go func() {
		// Keep restoreLock held through shutdown so no concurrent upload can race.
		_ = restoreLock
		logger.InfoArgs("install", "Backup uploaded; requesting graceful shutdown to restore on startup...")
		time.Sleep(300 * time.Millisecond)
		backup.RequestGracefulRestart("install_backup_restore")
	}()
}

func (c *Controller) complete(ctx *gin.Context) {
	var request completeRequest
	if err := decodeJSON(ctx, &request); err != nil {
		api.RespondError(ctx, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateRequest(&request); err != nil {
		api.RespondError(ctx, http.StatusBadRequest, err.Error())
		return
	}

	c.mu.Lock()
	if c.state != "ready" {
		c.mu.Unlock()
		api.RespondError(ctx, http.StatusConflict, "installation is already completed or running")
		return
	}
	c.state = "completing"
	c.mu.Unlock()

	cfg, err := metricConfig(request)
	if err == nil {
		pingCtx, cancel := context.WithTimeout(ctx.Request.Context(), 15*time.Second)
		err = metricstore.TestConnection(pingCtx, cfg)
		cancel()
	}
	if err != nil {
		c.fail()
		api.RespondError(ctx, http.StatusBadRequest, fmt.Sprintf("monitoring database connection failed: %v", err))
		return
	}

	if err := c.createAccountAndSettings(&request, cfg); err != nil {
		c.fail()
		api.RespondError(ctx, http.StatusInternalServerError, "failed to save installation settings")
		return
	}

	c.mu.Lock()
	c.state = "completed"
	c.mu.Unlock()
	go func() {
		time.Sleep(500 * time.Millisecond)
		c.Deactivate()
		close(c.done)
	}()
	api.RespondSuccessMessage(ctx, "installation completed", gin.H{})
}

func (c *Controller) fail() {
	c.mu.Lock()
	c.state = "ready"
	c.mu.Unlock()
}

func (c *Controller) createAccountAndSettings(request *completeRequest, cfg *metricstore.MetricStoreConfig) error {
	var count int64
	if err := c.db.Model(&models.User{}).Count(&count).Error; err != nil {
		return err
	}
	if count != 0 {
		return fmt.Errorf("installation is already completed")
	}
	user, err := accounts.CreateAccountWithDB(c.db, request.Username, request.Password)
	if err != nil {
		return err
	}
	settings := map[string]any{
		appconfig.SitenameKey:         request.Sitename,
		appconfig.DescriptionKey:      request.Description,
		metricstore.MetricDBDriverKey: cfg.Driver,
		metricstore.MetricDBDSNKey:    cfg.DSN,
	}
	if err := appconfig.SetMany(settings); err != nil {
		_ = accounts.DeleteAccountByUsernameWithDB(c.db, user.Username)
		return err
	}
	return nil
}

func validateRequest(request *completeRequest) error {
	request.Username = strings.TrimSpace(request.Username)
	request.Sitename = strings.TrimSpace(request.Sitename)
	request.Description = strings.TrimSpace(request.Description)
	request.MetricDSN = strings.TrimSpace(request.MetricDSN)
	if request.Username == "" || utf8.RuneCountInString(request.Username) > 64 {
		return fmt.Errorf("username must be between 1 and 64 characters")
	}
	passwordLength := utf8.RuneCountInString(request.Password)
	if passwordLength < 8 || passwordLength > 256 {
		return fmt.Errorf("password must be between 8 and 256 characters")
	}
	if !hasStrongPassword(request.Password) {
		return fmt.Errorf("password must contain uppercase, lowercase letters, and numbers")
	}
	if request.Sitename == "" || utf8.RuneCountInString(request.Sitename) > 100 {
		return fmt.Errorf("site name must be between 1 and 100 characters")
	}
	if utf8.RuneCountInString(request.Description) > 1000 {
		return fmt.Errorf("site description must be at most 1000 characters")
	}
	if request.MetricDSN == "" {
		return fmt.Errorf("monitoring database DSN is required")
	}
	return nil
}

func hasStrongPassword(password string) bool {
	var upper, lower, digit bool
	for _, char := range password {
		upper = upper || unicode.IsUpper(char)
		lower = lower || unicode.IsLower(char)
		digit = digit || unicode.IsDigit(char)
	}
	return upper && lower && digit
}

func metricConfig(request completeRequest) (*metricstore.MetricStoreConfig, error) {
	dsn := request.MetricDSN
	driver, ok := metricstore.InferDriverFromDSN(dsn)
	if !ok {
		return nil, fmt.Errorf("cannot infer monitoring database type from DSN")
	}
	return &metricstore.MetricStoreConfig{Driver: string(driver), DSN: dsn}, nil
}

func decodeJSON(ctx *gin.Context, target any) error {
	ctx.Request.Body = http.MaxBytesReader(ctx.Writer, ctx.Request.Body, 1<<20)
	decoder := json.NewDecoder(ctx.Request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("invalid request body: %w", err)
	}
	return nil
}
