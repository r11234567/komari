package notifier

import (
	"fmt"
	"time"

	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/models"
	messageevent "github.com/komari-monitor/komari/database/models/messageEvent"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/expiry"
	"github.com/komari-monitor/komari/utils/messageSender"
	"github.com/komari-monitor/komari/utils/renewal"
)

func CheckExpireScheduledWork() {
	CheckExpire()
}

func CheckExpire() {
	cfg, err := config.GetMany(map[string]any{
		config.ExpireNotificationEnabledKey:  false,
		config.ExpireNotificationLeadDaysKey: 7,
	})
	if err != nil {
		return
	}

	clients_all, err := clients.GetAllClientBasicInfo()
	if err != nil {
		return
	}

	// 先执行在线节点自动续费，再重新读取节点列表，避免已续费节点误发过期告警。
	for _, client := range clients_all {
		renewal.CheckAndAutoRenewal(client)
	}
	clients_all, err = clients.GetAllClientBasicInfo()
	if err != nil {
		return
	}

	checkTime := time.Now().UTC()

	// 过期提醒检查（仅当启用过期通知时）
	if cfg[config.ExpireNotificationEnabledKey].(bool) {
		notificationLeadDays := int(cfg[config.ExpireNotificationLeadDaysKey].(float64)) // Json unmarshal 会将数字解析为 float64
		if message := formatExpireNotificationMessage(clients_all, checkTime, notificationLeadDays); message != "" {
			messageSender.SendEvent(models.EventMessage{
				Kind:    messageSender.KindExpire,
				Event:   messageevent.Expire,
				Time:    time.Now().UTC(),
				Message: message,
				Emoji:   "⏳",
			})
		}
	}
}

const maxExpireNotificationLeadDays = 3650

func formatExpireNotificationMessage(clientsAll []models.Client, checkTime time.Time, notificationLeadDays int) string {
	if notificationLeadDays < 0 {
		notificationLeadDays = 0
	} else if notificationLeadDays > maxExpireNotificationLeadDays {
		notificationLeadDays = maxExpireNotificationLeadDays
	}
	notificationThreshold := checkTime.Add(time.Duration(notificationLeadDays) * 24 * time.Hour)
	var message string
	for _, client := range clientsAll {
		if !expiry.IsFinite(client.ExpiredAt) {
			continue
		}
		clientExpireTime := client.ExpiredAt.UTC()
		if clientExpireTime.Before(checkTime) {
			message += fmt.Sprintf("• %s (expired)\n", client.Name)
			continue
		}
		if clientExpireTime.Before(notificationThreshold) || clientExpireTime.Equal(notificationThreshold) {
			daysLeft := expiry.RemainingDaysCeil(clientExpireTime, checkTime)
			message += fmt.Sprintf("• %s (%dd)\n", client.Name, daysLeft)
		}
	}
	return message
}
