package pawpal

import (
	"fmt"
	"crypto/subtle"
)

type WebhookOutcome string

const (
	WebhookUnauthorized WebhookOutcome = "unauthorized"
	WebhookMalformed    WebhookOutcome = "malformed"
	WebhookApproved     WebhookOutcome = "approved"
)

type WebhookVerification struct {
	Outcome WebhookOutcome
	OrderID int64
}

func CreateCheckoutURL(orderID int64) string {
	return fmt.Sprintf("https://pawpal.example/checkout?orderId=%d", orderID)
}

func VerifyWebhook(providedKey, expectedKey string, payload any) WebhookVerification  {
	if len(providedKey) != len(expectedKey) {
		return WebhookVerification{Outcome: WebhookUnauthorized}
	}
	result := subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey))
	if result != 1 {
		return WebhookVerification{Outcome: WebhookUnauthorized}
	}
	payloadRecord, ok := payload.(map[string]any)
	if !ok {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	orderID, ok := payloadRecord["orderId"].(float64)
	if !ok {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	rOrderID := int64(orderID)
	if orderID != float64(rOrderID) ||rOrderID <= 0 || payloadRecord["status"] != "approved" {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	
	return WebhookVerification{Outcome: WebhookApproved, OrderID: rOrderID}
}
