package billing

import (
	"testing"

	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClientAfterBillingUpdateRejectsInvalidNegativePriceAndCycle(t *testing.T) {
	existing := models.Client{UUID: "c1", Price: 10, BillingCycle: 30, Currency: "USD"}

	_, _, err := clientAfterBillingUpdate(existing, map[string]any{"price": -99.5})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "price")

	_, _, err = clientAfterBillingUpdate(existing, map[string]any{"billing_cycle": -5})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "billing_cycle")

	next, changed, err := clientAfterBillingUpdate(existing, map[string]any{"price": -1, "billing_cycle": -1})
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, float64(-1), next.Price)
	assert.Equal(t, -1, next.BillingCycle)

	next, changed, err = clientAfterBillingUpdate(existing, map[string]any{"price": 0, "billing_cycle": 0})
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, float64(0), next.Price)
	assert.Equal(t, 0, next.BillingCycle)
}
