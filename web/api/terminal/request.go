package terminal

import "github.com/gin-gonic/gin"

func RequestTerminal(c *gin.Context) {
	c.JSON(410, gin.H{"error": "legacy terminal is disabled; use the account-isolated Connect workspace"})
}
