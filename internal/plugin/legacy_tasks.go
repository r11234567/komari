package plugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Calcium-Ion/moejs/syntax"
	"github.com/komari-monitor/komari/internal/plugin/legacyadapters"
	"github.com/komari-monitor/komari/pkg/rpc"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/proto"
)

// The complete legacy protocol literal maps to a fixed installed probe.
// Input commands never leave the panel, even for a granted package.
const legacyCPUCommand = legacyadapters.CPUCommand
const legacyCPUProbe = pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE

func scriptSHA256(script []byte) string {
	digest := sha256.Sum256(script)
	return hex.EncodeToString(digest[:])
}

type legacyTaskAdapter = legacyadapters.Adapter
type legacyTaskInput = legacyadapters.Input

const (
	legacyStart   = legacyadapters.ActionRun
	legacyRecover = legacyadapters.ActionRecover
	legacyCancel  = legacyadapters.ActionCancel
)

const (
	ExecutionTierUnspecified     uint32 = 0
	ExecutionTierSandboxOffline  uint32 = 1
	ExecutionTierSandboxNetwork  uint32 = 2
	ExecutionTierHostUnsandboxed uint32 = 3
)

func manifestExecutionTier(tasks []string) uint32 {
	if slices.Contains(tasks, "host.exec") {
		return ExecutionTierHostUnsandboxed
	}
	if slices.Contains(tasks, "sandbox.execNet") {
		return ExecutionTierSandboxNetwork
	}
	if slices.Contains(tasks, "sandbox.exec") {
		return ExecutionTierSandboxOffline
	}
	return ExecutionTierUnspecified
}

var legacyTaskAdapters = legacyadapters.All()

func executionTierGenericTask(tier uint32) (pluginjob.TaskKey, bool) {
	switch tier {
	case ExecutionTierSandboxOffline:
		return pluginjob.TaskKey{Name: "sandbox.exec", Version: 1}, true
	case ExecutionTierSandboxNetwork:
		return pluginjob.TaskKey{Name: "sandbox.execNet", Version: 1}, true
	case ExecutionTierHostUnsandboxed:
		return pluginjob.TaskKey{Name: "host.exec", Version: 1}, true
	default:
		return pluginjob.TaskKey{}, false
	}
}

// Review follows local code dependencies without evaluating the plugin. A
// marker only proposes a task or execution tier for approval; dispatch validates the request.
func reviewedLegacyTasks(dir, entry string, source []byte) []string {
	tasks, _, _ := reviewedLegacyExec(dir, entry, source)
	return tasks
}

func containsIPQAMarker(text string) bool {
	return strings.Contains(text, ".ipqa") ||
		strings.Contains(text, "IPQA_DIR") ||
		strings.Contains(text, "/exports/ipqa")
}

func collectObjectPropertyStringKeys(script syntax.Node) map[*syntax.StringLit]bool {
	keys := make(map[*syntax.StringLit]bool)
	syntax.Inspect(script, func(node syntax.Node) bool {
		if prop, ok := node.(*syntax.Property); ok && !prop.Computed {
			if keyLit, ok := prop.Key.(*syntax.StringLit); ok {
				keys[keyLit] = true
			}
		}
		return true
	})
	return keys
}

const commandPosPrefix = `(?:^|[\n;|&('"` + "`" + `]|\$\(|&&|\|\|)\s*(?:(?:sudo|env\s+[A-Za-z_][A-Za-z0-9_]*=\S+|command|builtin|timeout\s+\S+)\s+)*`

var (
	reTier2Command = regexp.MustCompile(`(?i)` + commandPosPrefix + `(?:` +
		`systemctl(?:\s|$)|` +
		`service\s+[a-z0-9_.@-]+\s+(?:start|stop|restart|reload|force-reload|status|enable|disable|mask|unmask)(?:\s|$)|` +
		`apt-get(?:\s|$)|apt\s+(?:install|remove|purge|autoremove|update|upgrade|full-upgrade|dist-upgrade|edit-sources)(?:\s|$)|aptitude\s+(?:install|remove|purge|safe-upgrade)(?:\s|$)|` +
		`(?:yum|dnf)\s+(?:install|remove|update|upgrade|erase|reinstall)(?:\s|$)|apk\s+(?:add|del|upgrade)(?:\s|$)|pacman\s+-[su]|zypper\s+(?:in|install|rm|remove|up|update)(?:\s|$)|` +
		`(?:iptables|ip6tables|ebtables|arptables|firewall-cmd)(?:\s|$)|nft\s+(?:list|add|delete|flush|table|chain|rule)(?:\s|$)|ufw\s+(?:allow|deny|reject|enable|disable|status|reset|reload|delete)(?:\s|$)|` +
		`sysctl\s+-w(?:\s|$)|crontab(?:\s|$)|useradd(?:\s|$)|usermod(?:\s|$)|userdel(?:\s|$)|groupadd(?:\s|$)|passwd(?:\s|$)|chpasswd(?:\s|$)|` +
		`(?:nohup|setsid)\s+\S+` +
		`)`)
	reTier2HostPath = regexp.MustCompile(`(?i)(?:/etc/(?:systemd/|init\.d/|cron\.|crontab\b|sudoers(?:\.d/)?|ssh/sshd_config|nginx/|caddy/|apache2/|sysctl(?:\.conf|\.d/))|/usr/local/bin/)`)
	reTier2EtcWrite = regexp.MustCompile(`(?i)(?:(?:>|>>)\s*|\b(?:tee\s+(?:-a\s+)?|rm\s+(?:-[a-zA-Z]+\s+)*|mkdir\s+(?:-p\s+)?|chmod\s+(?:-[a-zA-Z]+(?:\s+)?)*\S+\s+|chown\s+(?:-[a-zA-Z]+\s+)*\S+\s+|sed\s+-i[^\n]*\s+|(?:cp|mv|ln|install)\s+[^\n]*\s+))/etc/[a-z0-9_.-]`)

	reTier1DirectTool = regexp.MustCompile(`(?i)(?:\b(?:mediaunlocktest|unlock-test|speedtest-cli|speedtest|iperf3?)\b|bash\s+<\s*\(\s*curl\b)`)
	reTier1Command    = regexp.MustCompile(`(?i)` + commandPosPrefix + `(?:` +
		`(?:curl|wget)\s+\S+|` +
		`ping6?\s+(?:-[0-9a-zA-Z]+|[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:]+|[a-z0-9-]+(?:\.[a-z0-9-]+)+)|` +
		`(?:nc|ncat|netcat|socat)\s+(?:-[a-zA-Z]+\s+)*\S+\s+\d+|` +
		`(?:dig|nslookup|traceroute6?|tracepath|mtr)\s+\S+` +
		`)`)
)

func containsTier2HostMarker(text string) bool {
	return reTier2Command.MatchString(text) || reTier2HostPath.MatchString(text) || reTier2EtcWrite.MatchString(text)
}

func containsTier1NetworkMarker(text string) bool {
	return reTier1DirectTool.MatchString(text) || reTier1Command.MatchString(text)
}

const (
	maxResolveDepth       = 8
	maxResolveSteps       = 256
	maxResolveCandidates  = 32
	maxResolveStringBytes = 16 << 10
	maxBindingRHS         = 32
	maxFuncReturns        = 16
)

type bindingEntry struct {
	expr     syntax.Expr
	appendOp bool
}

type localStringBindings struct {
	byBinding map[*syntax.Binding][]bindingEntry
	byName    map[string][]bindingEntry
}

type resolveState struct {
	visitingBindings map[*syntax.Binding]bool
	visitingNames    map[string]bool
	visitingFuncs    map[string]bool
	steps            int
}

func newResolveState() *resolveState {
	return &resolveState{
		visitingBindings: make(map[*syntax.Binding]bool),
		visitingNames:    make(map[string]bool),
		visitingFuncs:    make(map[string]bool),
	}
}

func clipCommandText(s string) string {
	if len(s) <= maxResolveStringBytes {
		return s
	}
	return s[:maxResolveStringBytes]
}

func appendCandidate(out []string, s string) []string {
	if len(out) >= maxResolveCandidates || s == "" {
		return out
	}
	s = clipCommandText(s)
	if !slices.Contains(out, s) {
		out = append(out, s)
	}
	return out
}

func collectLocalStringBindings(script syntax.Node) localStringBindings {
	bindings := localStringBindings{
		byBinding: make(map[*syntax.Binding][]bindingEntry),
		byName:    make(map[string][]bindingEntry),
	}
	record := func(target syntax.Pattern, val syntax.Expr, appendOp bool) {
		if val == nil {
			return
		}
		id, ok := target.(*syntax.Ident)
		if !ok {
			return
		}
		ent := bindingEntry{expr: val, appendOp: appendOp}
		if id.Binding != nil && len(bindings.byBinding[id.Binding]) < maxBindingRHS {
			bindings.byBinding[id.Binding] = append(bindings.byBinding[id.Binding], ent)
		}
		if len(bindings.byName[id.Name]) < maxBindingRHS {
			bindings.byName[id.Name] = append(bindings.byName[id.Name], ent)
		}
	}
	syntax.Inspect(script, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.VarDecl:
			for _, d := range n.Decls {
				record(d.Target, d.Init, false)
			}
		case *syntax.AssignExpr:
			if n.Op == syntax.Assign {
				record(n.Target, n.Value, false)
			} else if n.Op == syntax.AddAssign {
				record(n.Target, n.Value, true)
			}
		}
		return true
	})
	return bindings
}

func calledFuncName(callee syntax.Expr) string {
	switch c := callee.(type) {
	case *syntax.Ident:
		return c.Name
	case *syntax.MemberExpr:
		if !c.Computed {
			if prop, ok := c.Prop.(*syntax.Ident); ok {
				return prop.Name
			}
		}
	}
	return ""
}

func resolveCommandTexts(expr syntax.Expr, bindings localStringBindings, funcReturns map[string][]syntax.Expr, state *resolveState, depth int) []string {
	if expr == nil || state == nil || depth > maxResolveDepth || state.steps >= maxResolveSteps {
		return nil
	}
	state.steps++
	switch e := expr.(type) {
	case *syntax.StringLit:
		return []string{clipCommandText(e.Value)}
	case *syntax.TemplateLit:
		var parts []string
		for i, q := range e.Quasis {
			if q.Cooked != "" {
				parts = append(parts, q.Cooked)
			}
			if i < len(e.Exprs) {
				if sub := resolveCommandTexts(e.Exprs[i], bindings, funcReturns, state, depth+1); len(sub) > 0 {
					parts = append(parts, sub[0])
				} else {
					parts = append(parts, " ")
				}
			}
		}
		if len(parts) == 0 {
			return nil
		}
		return []string{clipCommandText(strings.Join(parts, ""))}
	case *syntax.BinaryExpr:
		if e.Op != syntax.Plus {
			return nil
		}
		left := resolveCommandTexts(e.X, bindings, funcReturns, state, depth+1)
		right := resolveCommandTexts(e.Y, bindings, funcReturns, state, depth+1)
		if len(left) == 0 {
			return right
		}
		if len(right) == 0 {
			return left
		}
		var out []string
		for _, l := range left {
			for _, r := range right {
				out = appendCandidate(out, l+r)
				if len(out) >= maxResolveCandidates {
					return out
				}
			}
		}
		return out
	case *syntax.ArrayLit:
		var parts []string
		for _, el := range e.Elems {
			if sub := resolveCommandTexts(el, bindings, funcReturns, state, depth+1); len(sub) > 0 {
				parts = append(parts, sub[0])
			}
		}
		if len(parts) == 0 {
			return nil
		}
		return []string{clipCommandText(strings.Join(parts, " "))}
	case *syntax.CallExpr:
		if mem, ok := e.Callee.(*syntax.MemberExpr); ok && !mem.Computed {
			if prop, ok := mem.Prop.(*syntax.Ident); ok && prop.Name == "join" {
				if arr, ok := mem.Object.(*syntax.ArrayLit); ok {
					sep := ","
					if len(e.Args) > 0 {
						if args := resolveCommandTexts(e.Args[0], bindings, funcReturns, state, depth+1); len(args) > 0 {
							sep = args[0]
						}
					}
					var parts []string
					for _, el := range arr.Elems {
						if sub := resolveCommandTexts(el, bindings, funcReturns, state, depth+1); len(sub) > 0 {
							parts = append(parts, sub[0])
						}
					}
					if len(parts) == 0 {
						return nil
					}
					return []string{clipCommandText(strings.Join(parts, sep))}
				}
			}
		}
		fnName := calledFuncName(e.Callee)
		if fnName == "" || state.visitingFuncs[fnName] {
			return nil
		}
		rets := funcReturns[fnName]
		if len(rets) == 0 {
			return nil
		}
		state.visitingFuncs[fnName] = true
		defer delete(state.visitingFuncs, fnName)
		var out []string
		for _, retExpr := range rets {
			if state.steps >= maxResolveSteps || len(out) >= maxResolveCandidates {
				break
			}
			for _, s := range resolveCommandTexts(retExpr, bindings, funcReturns, state, depth+1) {
				out = appendCandidate(out, s)
			}
		}
		return out
	case *syntax.Ident:
		var entries []bindingEntry
		if e.Binding != nil {
			if state.visitingBindings[e.Binding] {
				return nil
			}
			state.visitingBindings[e.Binding] = true
			defer delete(state.visitingBindings, e.Binding)
			entries = bindings.byBinding[e.Binding]
		}
		if len(entries) == 0 {
			if state.visitingNames[e.Name] {
				return nil
			}
			state.visitingNames[e.Name] = true
			defer delete(state.visitingNames, e.Name)
			entries = bindings.byName[e.Name]
		}
		var out []string
		var accum string
		var chunkCandidates []string
		flushAccum := func() {
			if accum != "" {
				out = appendCandidate(out, accum)
				accum = ""
			}
		}
		for _, ent := range entries {
			if state.steps >= maxResolveSteps {
				break
			}
			subs := resolveCommandTexts(ent.expr, bindings, funcReturns, state, depth+1)
			if len(subs) == 0 {
				continue
			}
			if ent.appendOp {
				accum = clipCommandText(accum + subs[0])
			} else {
				flushAccum()
				accum = clipCommandText(subs[0])
			}
			chunkCandidates = appendCandidate(chunkCandidates, subs[0])
			for _, s := range subs[1:] {
				chunkCandidates = appendCandidate(chunkCandidates, s)
			}
		}
		flushAccum()
		for _, s := range chunkCandidates {
			out = appendCandidate(out, s)
		}
		return out
	}
	return nil
}

func objectPropName(prop *syntax.Property) string {
	if prop == nil || prop.Computed {
		return ""
	}
	switch k := prop.Key.(type) {
	case *syntax.Ident:
		return k.Name
	case *syntax.StringLit:
		return k.Value
	default:
		return ""
	}
}

func callReferencesAdminExec(call *syntax.CallExpr) bool {
	matched := false
	for _, arg := range call.Args {
		switch a := arg.(type) {
		case *syntax.StringLit:
			if a.Value == "admin:exec" {
				matched = true
			}
		case *syntax.TemplateLit:
			if len(a.Quasis) == 1 && a.Quasis[0].Cooked == "admin:exec" {
				matched = true
			}
		}
	}
	return matched
}

func classifyCommandTextTier(text string, inExecCall bool) uint32 {
	if containsTier2HostMarker(text) {
		return ExecutionTierHostUnsandboxed
	}
	if containsTier1NetworkMarker(text) {
		return ExecutionTierSandboxNetwork
	}
	if inExecCall {
		lower := strings.ToLower(text)
		if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") {
			return ExecutionTierSandboxNetwork
		}
	}
	return ExecutionTierUnspecified
}

type parsedLegacyModule struct {
	script   *syntax.Script
	propKeys map[*syntax.StringLit]bool
	bindings localStringBindings
}

func recordNamedFunction(name string, fn *syntax.Function, funcReturns map[string][]syntax.Expr, execWrappers map[string]bool) {
	if name == "" || fn == nil {
		return
	}
	if fn.ExprBody != nil {
		if len(funcReturns[name]) < maxFuncReturns {
			funcReturns[name] = append(funcReturns[name], fn.ExprBody)
		}
		syntax.Inspect(fn.ExprBody, func(n syntax.Node) bool {
			if call, ok := n.(*syntax.CallExpr); ok && callReferencesAdminExec(call) {
				execWrappers[name] = true
			}
			return true
		})
	}
	if fn.Body != nil {
		syntax.Inspect(fn.Body, func(n syntax.Node) bool {
			switch node := n.(type) {
			case *syntax.ReturnStmt:
				if node.Result != nil && len(funcReturns[name]) < maxFuncReturns {
					funcReturns[name] = append(funcReturns[name], node.Result)
				}
			case *syntax.CallExpr:
				if callReferencesAdminExec(node) {
					execWrappers[name] = true
				}
			}
			return true
		})
	}
}

func assignTargetFuncName(target syntax.Pattern) string {
	switch t := target.(type) {
	case *syntax.Ident:
		return t.Name
	case *syntax.MemberExpr:
		if !t.Computed {
			if prop, ok := t.Prop.(*syntax.Ident); ok {
				return prop.Name
			}
		}
	}
	return ""
}

func reviewedLegacyExec(dir, entry string, source []byte) ([]string, []string, uint32) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return []string{}, nil, ExecutionTierUnspecified
	}
	defer root.Close()
	const maxModuleBytes = 4 << 20
	const maxReviewBytes = 8 << 20
	const maxReviewModules = 48
	seenExec := false
	seenIPQA := false
	highestTier := ExecutionTierUnspecified
	seen := map[string]bool{filepath.Clean(entry): true}
	pending := []string{filepath.Clean(entry)}
	budget := maxReviewBytes

	var modules []parsedLegacyModule
	funcReturns := make(map[string][]syntax.Expr)
	execWrappers := make(map[string]bool)

	// Pass 1: parse reachable local modules and collect function returns & admin:exec wrappers.
	for len(pending) > 0 && budget > 0 {
		file := pending[0]
		pending = pending[1:]
		code := source
		if file != filepath.Clean(entry) {
			module, err := root.Open(file)
			if err != nil {
				continue
			}
			code, err = io.ReadAll(io.LimitReader(module, int64(min(maxModuleBytes, budget))+1))
			_ = module.Close()
			if err != nil {
				continue
			}
		}
		budget -= len(code)
		if len(code) > maxModuleBytes || budget < 0 {
			continue
		}
		script, err := syntax.ParseScript(file, string(code), syntax.Options{})
		if err != nil {
			continue
		}
		propKeys := collectObjectPropertyStringKeys(script)
		bindings := collectLocalStringBindings(script)
		syntax.Inspect(script, func(node syntax.Node) bool {
			switch node := node.(type) {
			case *syntax.StringLit:
				if propKeys[node] {
					return true
				}
				seenExec = seenExec || node.Value == "admin:exec"
				seenIPQA = seenIPQA || containsIPQAMarker(node.Value)
			case *syntax.TemplateLit:
				if len(node.Quasis) == 1 && node.Quasis[0].Cooked == "admin:exec" {
					seenExec = true
				}
				for _, text := range node.Quasis {
					seenIPQA = seenIPQA || containsIPQAMarker(text.Cooked)
				}
			case *syntax.FuncDecl:
				if node.Func != nil && node.Func.Name != nil {
					recordNamedFunction(node.Func.Name.Name, node.Func, funcReturns, execWrappers)
				}
			case *syntax.VarDecl:
				for _, d := range node.Decls {
					if fn, ok := d.Init.(*syntax.Function); ok {
						if id, ok := d.Target.(*syntax.Ident); ok {
							recordNamedFunction(id.Name, fn, funcReturns, execWrappers)
						}
					}
				}
			case *syntax.AssignExpr:
				if fn, ok := node.Value.(*syntax.Function); ok {
					recordNamedFunction(assignTargetFuncName(node.Target), fn, funcReturns, execWrappers)
				}
			case *syntax.Property:
				if fn, ok := node.Value.(*syntax.Function); ok {
					recordNamedFunction(objectPropName(node), fn, funcReturns, execWrappers)
				}
			case *syntax.CallExpr:
				for _, module := range legacyRequiredModules(file, node) {
					if !seen[module] && len(seen) < maxReviewModules {
						seen[module] = true
						pending = append(pending, module)
					}
				}
			}
			return true
		})
		modules = append(modules, parsedLegacyModule{
			script:   script,
			propKeys: propKeys,
			bindings: bindings,
		})
	}

	if !seenExec {
		return []string{}, nil, ExecutionTierUnspecified
	}

	// Pass 2: inspect command contexts (direct admin:exec args, wrapper calls, and command object fields),
	// never classifying arbitrary help/README prose literals outside command positions.
	for _, mod := range modules {
		classifyExpr := func(expr syntax.Expr) {
			if expr == nil {
				return
			}
			for _, resolved := range resolveCommandTexts(expr, mod.bindings, funcReturns, newResolveState(), 0) {
				if tier := classifyCommandTextTier(resolved, true); tier > highestTier {
					highestTier = tier
				}
			}
			syntax.Inspect(expr, func(inner syntax.Node) bool {
				switch lit := inner.(type) {
				case *syntax.StringLit:
					if !mod.propKeys[lit] {
						if tier := classifyCommandTextTier(lit.Value, true); tier > highestTier {
							highestTier = tier
						}
					}
				case *syntax.TemplateLit:
					for _, text := range lit.Quasis {
						if tier := classifyCommandTextTier(text.Cooked, true); tier > highestTier {
							highestTier = tier
						}
					}
				}
				return true
			})
		}
		classifyCallArgs := func(call *syntax.CallExpr) {
			for _, arg := range call.Args {
				if obj, ok := arg.(*syntax.ObjectLit); ok {
					inspectedNamed := false
					for _, prop := range obj.Props {
						if name := objectPropName(prop); name == "command" || name == "cmd" || name == "script" {
							inspectedNamed = true
							classifyExpr(prop.Value)
						}
					}
					if !inspectedNamed {
						for _, prop := range obj.Props {
							if objectPropName(prop) != "clients" && prop.Value != nil {
								classifyExpr(prop.Value)
							}
						}
					}
					continue
				}
				classifyExpr(arg)
			}
		}
		syntax.Inspect(mod.script, func(node syntax.Node) bool {
			switch n := node.(type) {
			case *syntax.CallExpr:
				if callReferencesAdminExec(n) || execWrappers[calledFuncName(n.Callee)] {
					classifyCallArgs(n)
				}
			case *syntax.ObjectLit:
				for _, prop := range n.Props {
					if name := objectPropName(prop); name == "command" || name == "cmd" || name == "script" {
						classifyExpr(prop.Value)
					}
				}
			}
			return true
		})
	}

	var legacyExports []string
	if seenIPQA {
		legacyExports = []string{"ipqa"}
	}
	if highestTier == ExecutionTierUnspecified {
		highestTier = ExecutionTierSandboxOffline
	}
	return []string{}, legacyExports, highestTier
}

func legacyRequiredModules(file string, call *syntax.CallExpr) []string {
	callee, ok := call.Callee.(*syntax.Ident)
	if !ok || callee.Name != "require" || len(call.Args) != 1 {
		return nil
	}
	path, ok := call.Args[0].(*syntax.StringLit)
	if !ok || (!strings.HasPrefix(path.Value, "./") && !strings.HasPrefix(path.Value, "../")) {
		return nil
	}
	module := filepath.Join(filepath.Dir(file), path.Value)
	if !filepath.IsLocal(module) {
		return nil
	}
	if ext := filepath.Ext(module); ext == ".js" || ext == ".cjs" {
		return []string{module}
	}
	return []string{module + ".js", filepath.Join(module, "index.js")}
}

func legacySubmitTask(_ context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	params, _ := req.Params.(map[string]any)
	command, _ := params["command"].(string)
	if len(params) != 2 || strings.TrimSpace(command) == "" {
		return nil, rpc.MakeError(rpc.PermissionDenied, fmt.Errorf("%w: legacy command is required", legacyadapters.ErrUnsupportedLegacyScript).Error(), nil)
	}
	var input struct{ Clients []string }
	if err := req.BindParams(&input); err != nil || len(input.Clients) == 0 || len(input.Clients) > maxLegacyInventory {
		return nil, rpc.MakeError(rpc.InvalidParams, "invalid Agent targets", nil)
	}
	slices.Sort(input.Clients)
	input.Clients = slices.Compact(input.Clients)
	digest, selected, _, err := PluginJobTargets(inst.info.Short)
	if err != nil {
		return nil, rpc.MakeError(rpc.PermissionDenied, "plugin package needs Agent authorization", nil)
	}

	if len(command) > pluginjob.MaxExecCommandBytes || strings.ContainsRune(command, '\x00') {
		return nil, rpc.MakeError(rpc.InvalidParams, "legacy command exceeds bounds or contains invalid characters", nil)
	}
	review, revErr := readPackage(digest)
	if revErr != nil || review.ApprovedExecutionTier == ExecutionTierUnspecified {
		return nil, rpc.MakeError(rpc.PermissionDenied, fmt.Errorf("%w: legacy command has no approved execution tier", legacyadapters.ErrUnsupportedLegacyScript).Error(), nil)
	}
	targetTask, ok := executionTierGenericTask(review.ApprovedExecutionTier)
	if !ok {
		return nil, rpc.MakeError(rpc.PermissionDenied, "legacy command execution tier is invalid", nil)
	}
	exports := PluginJobExports(digest)
	escaped, err := marshalGenericExecParams(review.ApprovedExecutionTier, command, pluginjob.NormalizeScratchScope(inst.info.Short), exports)
	if err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	operation := legacyTaskInput{Parameters: escaped, Action: legacyStart}
	approvedTasks := PluginJobTasks(inst.info.Short, digest)
	if !slices.ContainsFunc(approvedTasks, func(approved pluginjob.Task) bool { return approved.Key() == targetTask }) {
		return nil, rpc.MakeError(rpc.PermissionDenied, "legacy task is outside the package review", nil)
	}
	targetMode := PluginJobTargetMode(inst.info.Short, digest)
	var allowed, denied []string
	for _, node := range input.Clients {
		if len(node) == 0 || len(node) > 128 {
			return nil, rpc.MakeError(rpc.InvalidParams, "invalid Agent target", nil)
		}
		if targetMode == pluginjobv1.TargetMode_TARGET_MODE_ALL_READY {
			if PluginJobs.CanDispatch(node, inst.info.Short, digest, approvedTasks, exports) {
				allowed = append(allowed, node)
			} else {
				denied = append(denied, node)
			}
		} else if slices.Contains(selected, node) {
			allowed = append(allowed, node)
		} else {
			denied = append(denied, node)
		}
	}
	task, _ := pluginjob.ByKey(targetTask)
	id, err := PluginJobs.submitLegacy(inst.ctx, inst.info.Short, digest, inst.generation, task, operation.Parameters, allowed, denied, operation.RunID)
	if err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, err.Error(), nil)
	}
	return map[string]any{"task_id": id}, nil
}

func marshalGenericExecParams(tier uint32, command, scratchScope string, exportNames []string) ([]byte, error) {
	switch tier {
	case ExecutionTierSandboxOffline:
		payload := map[string]any{
			"command":        command,
			"timeoutSeconds": 60,
			"networkMode":    "SANDBOX_NETWORK_MODE_NONE",
			"scratchScope":   scratchScope,
		}
		if len(exportNames) > 0 {
			payload["exportNames"] = exportNames
		}
		return json.Marshal(payload)
	case ExecutionTierSandboxNetwork:
		payload := map[string]any{
			"command":        command,
			"timeoutSeconds": 180,
			"networkMode":    "SANDBOX_NETWORK_MODE_EGRESS",
			"scratchScope":   scratchScope,
		}
		if len(exportNames) > 0 {
			payload["exportNames"] = exportNames
		}
		return json.Marshal(payload)
	case ExecutionTierHostUnsandboxed:
		return json.Marshal(map[string]any{
			"command":        command,
			"timeoutSeconds": 60,
		})
	default:
		return nil, errors.New("unsupported execution tier")
	}
}

func (q *PluginJobQueue) legacyRun(inst *Instance, digest string, key pluginjob.TaskKey, operation legacyTaskInput, nodes []string) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	q.prunePendingLocked(now)
	for id, batch := range q.batches {
		if batch.legacyRun != operation.RunID || batch.pluginID != inst.info.Short ||
			batch.generation != inst.generation || batch.digest != digest || batch.task.Key() != key ||
			now.Sub(batch.created) >= pluginJobRetention {
			continue
		}
		for _, node := range nodes {
			if _, rejected := batch.rejected[node]; batch.jobs[node] == nil && !rejected {
				return "", errors.New("Agent is outside the plugin run")
			}
		}
		if operation.Action == legacyCancel {
			for _, node := range nodes {
				if job := batch.jobs[node]; job != nil {
					q.cancelLocked(job)
				}
			}
		}
		return id, nil
	}
	return "", errors.New("plugin run not found")
}

func legacyGetTaskResults(_ context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	params, _ := req.Params.(map[string]any)
	id, ok := params["task_id"].(string)
	if !ok || len(id) != 36 || len(params) != 1 {
		return nil, rpc.MakeError(rpc.InvalidParams, "invalid plugin task identifier", nil)
	}
	digest, targets, _, err := PluginJobTargets(inst.info.Short)
	if err != nil {
		return nil, rpc.MakeError(rpc.PermissionDenied, "plugin package needs Agent authorization", nil)
	}
	detailed := req.Method == "admin:getTaskById"
	allReady := PluginJobTargetMode(inst.info.Short, digest) == pluginjobv1.TargetMode_TARGET_MODE_ALL_READY
	result, err := PluginJobs.legacyResults(inst, digest, id, detailed, targets, allReady)
	if err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, err.Error(), nil)
	}
	if detailed {
		return map[string]any{"results": result}, nil
	}
	return result, nil
}

func legacyGetSpecificTaskResult(_ context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	params, _ := req.Params.(map[string]any)
	id, ok := params["task_id"].(string)
	uuidStr, uuidOK := params["uuid"].(string)
	if !uuidOK {
		uuidStr, uuidOK = params["client"].(string)
	}
	if !ok || len(id) != 36 || !uuidOK || len(uuidStr) == 0 || len(uuidStr) > 128 {
		return nil, rpc.MakeError(rpc.InvalidParams, "invalid plugin task or client identifier", nil)
	}
	digest, targets, _, err := PluginJobTargets(inst.info.Short)
	if err != nil {
		return nil, rpc.MakeError(rpc.PermissionDenied, "plugin package needs Agent authorization", nil)
	}
	allReady := PluginJobTargetMode(inst.info.Short, digest) == pluginjobv1.TargetMode_TARGET_MODE_ALL_READY
	rows, err := PluginJobs.legacyResults(inst, digest, id, true, targets, allReady)
	if err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, err.Error(), nil)
	}
	for _, raw := range rows {
		row, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if clientID, _ := row["client"].(string); clientID == uuidStr {
			return row, nil
		}
	}
	return nil, rpc.MakeError(rpc.NotFound, "No result found for this task and client", nil)
}

func (q *PluginJobQueue) legacyResults(inst *Instance, digest, id string, detailed bool, targets []string, allReady bool) ([]any, error) {
	q.mu.Lock()
	q.prunePendingLocked(time.Now())
	batch := q.batches[id]
	if batch == nil || batch.pluginID != inst.info.Short || batch.digest != digest || batch.generation != inst.generation ||
		time.Since(batch.created) >= pluginJobRetention {
		q.mu.Unlock()
		return nil, errors.New("plugin task not found")
	}
	var project func(proto.Message) (string, bool)
	var execProject func(proto.Message) (int32, string, bool)
	for _, adapter := range legacyTaskAdapters {
		if adapter.Task == batch.task.Key() {
			project = adapter.Project
			detailed = detailed || adapter.Detailed
			break
		}
	}
	if project == nil {
		switch batch.task.Name {
		case "sandbox.exec", "sandbox.execNet":
			execProject = projectSandboxExecResult
		case "host.exec":
			execProject = projectHostExecResult
		default:
			q.mu.Unlock()
			return nil, errors.New("plugin task not found")
		}
	}
	rows := make([]any, 0, len(batch.jobs)+len(batch.rejected))
	for node, outcome := range batch.rejected {
		rows = append(rows, legacyTaskRow(node, outcome, pluginjobv1.JobError_JOB_ERROR_UNSPECIFIED, batch.created, detailed))
	}
	type completed struct {
		report *pluginjobv1.ReportPluginJobRequest
		at     time.Time
	}
	reports := make(map[string]completed, len(batch.jobs))
	for node, job := range batch.jobs {
		if job.done != nil {
			if allReady || slices.Contains(targets, node) {
				reports[node] = completed{job.done, job.finishedAt}
			} else {
				rows = append(rows, legacyTaskRow(node, pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED, pluginjobv1.JobError_JOB_ERROR_UNSPECIFIED, job.finishedAt, detailed))
			}
		}
	}
	q.mu.Unlock()
	for node, finished := range reports {
		report := finished.report
		row := legacyTaskRow(node, report.Outcome, report.Error, finished.at, detailed)
		if report.Outcome == pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED {
			if value, valid := batch.task.Result(report); valid {
				if project != nil {
					if result, ok := project(value); ok {
						row["status"] = "completed"
						row["result"] = result
						if detailed {
							row["exit_code"] = 0
							delete(row, "error")
						}
					}
				} else if exitCode, result, ok := execProject(value); ok {
					if exitCode != 0 && batch.task.Name == "sandbox.exec" && isOfflineNetworkError(result) {
						result += "\n[Komari Sandbox] This plugin is running in Tier 0 (offline sandbox). To allow outbound HTTP/HTTPS, upgrade its Execution Tier to Tier 1 in Admin -> Plugins -> Package Approvals."
					}
					row["result"] = result
					if exitCode == 0 {
						row["status"] = "completed"
						if detailed {
							row["exit_code"] = 0
							delete(row, "error")
						}
					} else {
						row["status"] = "failed"
						if detailed {
							row["exit_code"] = exitCode
							row["error"] = result
						}
					}
				}
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func isOfflineNetworkError(output string) bool {
	lower := strings.ToLower(output)
	for _, needle := range []string{
		"network is unreachable",
		"could not resolve host",
		"temporary failure in name resolution",
		"name or service not known",
		"failed to connect",
		"connection refused",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func combineExecStreams(stdout, stderr string) string {
	if stderr == "" {
		return stdout
	}
	if stdout == "" {
		return stderr
	}
	if strings.HasSuffix(stdout, "\n") {
		return stdout + stderr
	}
	return stdout + "\n" + stderr
}

func projectSandboxExecResult(value proto.Message) (int32, string, bool) {
	res, ok := value.(*pluginjobv1.SandboxExecResult)
	if !ok || res == nil {
		return 1, "", false
	}
	return res.ExitCode, combineExecStreams(res.Stdout, res.Stderr), true
}

func projectHostExecResult(value proto.Message) (int32, string, bool) {
	res, ok := value.(*pluginjobv1.HostExecResult)
	if !ok || res == nil {
		return 1, "", false
	}
	return res.ExitCode, combineExecStreams(res.Stdout, res.Stderr), true
}

func legacyTaskRow(node string, outcome pluginjobv1.JobOutcome, failure pluginjobv1.JobError, at time.Time, detailed bool) map[string]any {
	row := map[string]any{"client": node, "status": "failed"}
	if detailed {
		row["finished_at"] = at.UTC().Format(time.RFC3339Nano)
		row["exit_code"] = 1
		message := "Plugin probe " + pluginOutcome(outcome)
		if code := pluginJobErrorCode(failure); code != "" {
			row["error_code"] = code
			message += " (" + code + ")"
		}
		row["error"] = message
		row["result"] = message
	}
	return row
}
