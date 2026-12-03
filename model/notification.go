// Copyright 2019 Jason Ertel (github.com/jertel).
// Copyright Security Onion Solutions LLC and/or licensed to Security Onion Solutions LLC under one
// or more contributor license agreements. Licensed under the Elastic License 2.0 as shown at
// https://securityonion.net/license; you may not use this file except in compliance with the
// Elastic License 2.0.

package model

import (
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	MAX_DESTINATION_ID_LEN   = 40
	MAX_DESTINATION_NAME_LEN = 50
)

var destinationIDRegex = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)

// IsValidDestinationID validates that a destination ID contains only safe alphanumeric, underscore, hyphen, or dot characters and does not exceed the maximum allowed length.
func IsValidDestinationID(id string) bool {
	return id != "" && len(id) <= MAX_DESTINATION_ID_LEN && destinationIDRegex.MatchString(id)
}

// ValidateDestinationName verifies that the given destination name does not exceed the maximum allowed length.
func ValidateDestinationName(name string) error {
	if len(name) > MAX_DESTINATION_NAME_LEN {
		return errors.New("destination name exceeds maximum allowed length")
	}
	return nil
}

const (
	NotificationSeverityInfo     = "info"
	NotificationSeverityLow      = "low"
	NotificationSeverityMedium   = "medium"
	NotificationSeverityHigh     = "high"
	NotificationSeverityCritical = "critical"

	SourceDetection = "detection"
	SourceMetric    = "metric"
	SourceAgentAI   = "agent_ai"
	SourceReport    = "report"
	SourcePcap      = "pcap"
	SourceClient    = "client"

	AttachmentModeLink   = "link"
	AttachmentModeAttach = "attach"
	AttachmentModeBoth   = "both"

	DefaultDestinationSOCBell = "soc-bell"

	NotificationAudienceEveryone = "everyone"
	NotificationAudienceYou      = "you"
	NotificationAudienceOthers   = "others"

	// Any other filter, including empty, means active: read or unread, but not dismissed.
	NotificationFilterUnread    = "unread"
	NotificationFilterDismissed = "dismissed"
	NotificationFilterAll       = "all"

	// Link labels the server sets; SOC shows them localized.
	NotificationLinkView            = "view"
	NotificationLinkDownload        = "download"
	NotificationLinkAiInvestigation = "aiInvestigation"
	NotificationLinkOpenInOnionAi   = "openInOnionAi"
	NotificationLinkGrid            = "grid"

	// Field names the server sets; SOC shows them localized. Alarm fields keep their 3.4.0
	// names because webhook consumers parse them.
	NotificationFieldJobId     = "jobId"
	NotificationFieldNodeId    = "nodeId"
	NotificationFieldUser      = "user"
	NotificationFieldSize      = "size"
	NotificationFieldTimeframe = "timeframe"
	NotificationFieldReport    = "report"
	NotificationFieldNode      = "Node"
	NotificationFieldMetric    = "Metric"
	NotificationFieldOperator  = "Operator"
	NotificationFieldThreshold = "Threshold"
	NotificationFieldValue     = "Value"
	NotificationFieldDuration  = "Duration"
	NotificationFieldTriggered = "Triggered"
)

// NotificationLinkOutbound maps each server link label to the label that destinations outside
// SOC show instead, since they can't localize it. Older SOC notifications store these labels.
var NotificationLinkOutbound = map[string]string{
	NotificationLinkView:            "🌐",
	NotificationLinkDownload:        "⬇",
	NotificationLinkAiInvestigation: "🔔",
	NotificationLinkOpenInOnionAi:   "💬",
	NotificationLinkGrid:            "SOC",
}

// IsServerNotificationLink reports whether label reads as one of the server's link labels, as a
// key or as its outbound label, ignoring case, spaces, invisible format characters, and emoji
// variation selectors. That also matches the English button text, such as "AI Investigation".
func IsServerNotificationLink(label string) bool {
	label = foldLinkLabel(label)
	for key, outbound := range NotificationLinkOutbound {
		if label == foldLinkLabel(key) || label == foldLinkLabel(outbound) {
			return true
		}
	}
	return false
}

// Variation selectors that pick an emoji's text or emoji form without changing how it reads.
const (
	emojiTextSelector         = 0xFE0E
	emojiPresentationSelector = 0xFE0F
)

func foldLinkLabel(label string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || r == emojiTextSelector || r == emojiPresentationSelector {
			return -1
		}
		return unicode.ToLower(r)
	}, label)
}

// DefaultDestinationSOCBellConfig returns the default DestinationConfig for the built-in SOC Notification Bell.
// The Name field is left empty so the client side can determine the localized display name.
func DefaultDestinationSOCBellConfig() DestinationConfig {
	enableRecipients := true
	return DestinationConfig{
		ID:                  DefaultDestinationSOCBell,
		Name:                "",
		Type:                "soc",
		Enabled:             true,
		RecipientsSupported: true,
		EnableRecipients:    &enableRecipients,
	}
}

// DefaultDestinationsMap returns a map containing the default SOC Bell destination.
func DefaultDestinationsMap() map[string]DestinationConfig {
	return map[string]DestinationConfig{
		DefaultDestinationSOCBell: DefaultDestinationSOCBellConfig(),
	}
}

// @Description Attachment represents a file or graph payload to be sent with a notification.
type Attachment struct {
	// The filename of the attachment.
	Filename string `json:"filename" example:"alert-report.pdf"`
	// The MIME content type of the attachment.
	ContentType string `json:"contentType" example:"application/pdf"`
	// The raw binary data of the attachment when embedded directly.
	Data []byte `json:"data,omitempty" swaggerignore:"true"`
	// Direct download URL if the attachment is hosted by SOC.
	URL string `json:"url,omitempty" example:"https://soc.example.com/api/reports/123/download"`
}

// @Description NotificationPayload is the context-agnostic structure sent to notification destinations.
type NotificationPayload struct {
	// The unique identifier for this notification.
	ID string `json:"id" example:"a1b2c3d4-e5f6-7890-abcd-ef1234567890"`
	// The source subsystem that originated this notification.
	Source string `json:"source" example:"detection" enums:"detection,metric,agent_ai,report,pcap,client"`
	// The brief title or headline of the notification.
	Title string `json:"title" example:"ET SCAN Potential SSH Scan"`
	// A human-readable summary describing the notification details.
	Summary string `json:"summary" example:"Inbound SSH scan detected from 192.168.1.100 against multiple internal hosts."`
	// The severity classification of this notification.
	Severity string `json:"severity" example:"high" enums:"info,low,medium,high,critical"`
	// The timestamp when this notification event occurred.
	Timestamp time.Time `json:"timestamp" example:"2026-08-17T12:00:00Z"`
	// Structured key-value fields providing context (e.g. host, IP, metric name).
	Fields map[string]string `json:"fields,omitempty" example:"src_ip:192.168.1.100,dst_ip:10.0.0.1"`
	// Deep-links back to relevant views or dashboards in SOC.
	Links map[string]string `json:"links,omitempty" example:"View in SOC:https://soc.example.com/#/alerts/123"`
	// Optional binary or URL attachments associated with this notification.
	Attachments []Attachment `json:"attachments,omitempty"`
	// Unique key used for duration silencing and debouncing.
	SilenceKey string `json:"silenceKey,omitempty" example:"detection:sigma:12345:192.168.1.100"`
	// Optional recipient user IDs targeted to receive this notification. When empty, broadcasts to all authorized users.
	Recipients []string `json:"recipients,omitempty" example:"user-1,user-2"`
	// Optional flag indicating whether destination activation schedules should be bypassed.
	BypassSchedules bool `json:"bypassSchedules,omitempty" example:"true"`
}

// GetRecipients returns the targeted recipient list for this notification payload.
func (p *NotificationPayload) GetRecipients() []string {
	if p == nil {
		return nil
	}
	return p.Recipients
}

// @Description SilenceParams specifies duration silencing parameters for debouncing alerts.
type SilenceParams struct {
	// Unique key used to evaluate suppression (e.g. source + rule ID + target).
	SilenceKey string `json:"silenceKey" example:"detection:sigma:12345:192.168.1.100"`
	// The duration window to suppress subsequent notifications after a trigger.
	SilenceDuration time.Duration `json:"silenceDuration" swaggertype:"primitive,integer" example:"900000000000"`
	// Number of triggers within the window before a notification is dispatched.
	ThresholdCount int `json:"thresholdCount,omitempty" example:"3"`
}

// @Description DestinationConfig defines the configuration for an individual notification destination channel.
type DestinationConfig struct {
	// The unique identifier for this destination (optional in config map, populated in API responses; max 40 characters).
	ID string `json:"id,omitempty" example:"soc-bell"`
	// Human-readable display name for this destination (max 50 characters).
	Name string `json:"name" example:"SOC Notification Bell"`
	// The channel driver type (e.g. soc, smtp, slack_webhook, matrix_hookshot_webhook, generic_webhook).
	Type string `json:"type" example:"soc" enums:"soc,smtp,slack_webhook,matrix_hookshot_webhook,generic_webhook"`
	// Indicates whether this destination is currently active and receiving alerts.
	Enabled bool `json:"enabled" example:"true"`
	// The IDs of the reusable activation schedules linked to this destination.
	ScheduleIDs []string `json:"scheduleIds,omitempty" example:"after-hours,weekends"`
	// Optional list of severities to limit notifications to (e.g. ["high", "critical"]). If empty, all severities are allowed.
	Severities []string `json:"severities,omitempty" example:"high,critical"`
	// Indicates whether the underlying channel driver supports recipient targeting (populated in API responses).
	RecipientsSupported bool `json:"recipientsSupported,omitempty" example:"true"`
	// Indicates whether the underlying channel driver supports attachments (populated in API responses).
	AttachmentsSupported bool `json:"attachmentsSupported,omitempty" example:"true"`
	// Indicates whether the underlying channel driver supports deep links (populated in API responses).
	LinksSupported bool `json:"linksSupported,omitempty" example:"true"`
	// For drivers that support recipient targeting, whether targeting is enabled (defaults to true for SOC).
	EnableRecipients *bool `json:"enableRecipients,omitempty" example:"true"`
	// When recipient targeting is not supported or disabled, whether to skip sending targeted notifications.
	SkipIfRecipients bool `json:"skipIfRecipients,omitempty" example:"false"`
	// Channel-specific driver parameters:
	//   - "soc":
	//       * "storeInPostgres" (bool): Persist notifications in PostgreSQL.
	//       * "attachmentMode" (string): "link", "attach", or "both".
	//   - "smtp":
	//       * "host" (string, required): SMTP server hostname or IP address.
	//       * "port" (int): SMTP server port (default 25, 587, or 465).
	//       * "from" (string, required): Sender email address (e.g., "alerts@example.com").
	//       * "to" ([]string): Default recipient email addresses.
	//       * "username" (string): SMTP authentication username.
	//       * "password" (string): SMTP authentication password.
	//       * "useTls" (bool): Use TLS / STARTTLS.
	//       * "insecureSkipVerify" (bool): Skip TLS certificate verification.
	//       * "authType" (string): Auth mechanism ("plain", "login", "cram-md5").
	//       * "attachmentMode" (string): "both", "attach", or "link" (default "both").
	//   - "slack_webhook":
	//       * "webhookUrl" (string, required): Slack Incoming Webhook URL (e.g., "https://hooks.slack.com/services/...").
	//       * "insecureSkipVerify" (bool): Skip TLS certificate verification.
	//   - "matrix_hookshot_webhook":
	//       * "webhookUrl" (string, required): Matrix Hookshot webhook URL (e.g., "https://matrix.example.com/_matrix/hookshot/...").
	//       * "insecureSkipVerify" (bool): Skip TLS certificate verification.
	//   - "generic_webhook":
	//       * "webhookUrl" (string, required): HTTP or HTTPS webhook destination URL.
	//       * "format" (string): Payload format ("generic", "slack", or "matrix_hookshot", default "generic").
	//       * "method" (string): HTTP method (default "POST").
	//       * "headers" (map[string]string): Custom HTTP headers.
	//       * "timeoutSeconds" (int): Request timeout in seconds (default 15).
	//       * "insecureSkipVerify" (bool): Skip TLS certificate verification.
	Params map[string]interface{} `json:"params,omitempty"`
}

// @Description NotificationConfig defines the top-level configuration for the notification subsystem.
type NotificationConfig struct {
	// Indicates whether the notification subsystem is globally enabled.
	Enabled bool `json:"enabled" example:"true"`
	// Global silence window in seconds applied to debounced notifications.
	GlobalSilenceWindowSeconds int `json:"globalSilenceWindowSeconds" example:"300"`
	// Number of days to retain dismissed notifications before daily background pruning.
	DismissedPruneDays int `json:"dismissedPruneDays" example:"30"`
	// Maximum number of notifications returned to clients in list queries.
	MaxListLimit int `json:"maxListLimit,omitempty" example:"500"`
	// Connection timeout in seconds for outbound notification dispatches.
	ConnectionTimeoutSeconds int `json:"connectionTimeoutSeconds,omitempty" example:"15"`
	// Map of configured notification destinations keyed by destination identifier.
	Destinations map[string]DestinationConfig `json:"destinations,omitempty"`
}

// @Description NotificationRecord represents a persisted notification with user-specific state.
type NotificationRecord struct {
	// The unique identifier for this notification.
	ID string `json:"id" example:"a1b2c3d4-e5f6-7890-abcd-ef1234567890"`
	// The source subsystem that originated this notification.
	Source string `json:"source" example:"detection" enums:"detection,metric,agent_ai,report,pcap,client"`
	// The brief title or headline of the notification.
	Title string `json:"title" example:"ET SCAN Potential SSH Scan"`
	// A human-readable summary describing the notification details.
	Summary string `json:"summary" example:"Inbound SSH scan detected from 192.168.1.100."`
	// The severity classification of this notification.
	Severity string `json:"severity" example:"high" enums:"info,low,medium,high,critical"`
	// Structured key-value fields providing context (e.g. host, IP, metric name).
	Fields map[string]string `json:"fields,omitempty" example:"src_ip:192.168.1.100,dst_ip:10.0.0.1"`
	// Deep-links back to relevant views or dashboards in SOC.
	Links map[string]string `json:"links,omitempty" example:"View in SOC:https://soc.example.com/#/alerts/123"`
	// Optional binary or URL attachments associated with this notification.
	Attachments []Attachment `json:"attachments,omitempty"`
	// Unique key used for duration silencing and debouncing.
	SilenceKey string `json:"silenceKey,omitempty" example:"detection:sigma:12345:192.168.1.100"`
	// The timestamp when this notification was created.
	CreatedAt time.Time `json:"createdAt" example:"2026-08-17T12:00:00Z"`
	// Indicates whether this notification has been marked as read by the user.
	IsRead bool `json:"isRead" example:"false"`
	// The timestamp when the notification was marked as read.
	ReadAt *time.Time `json:"readAt,omitempty" example:"2026-08-17T12:05:00Z"`
	// Indicates whether this notification has been dismissed by the user.
	IsDismissed bool `json:"isDismissed" example:"false"`
	// The timestamp when the notification was dismissed.
	DismissedAt *time.Time `json:"dismissedAt,omitempty" example:"2026-08-17T12:10:00Z"`
	// Optional recipient user IDs targeted to receive this notification.
	Recipients []string `json:"recipients,omitempty" example:"user-1,user-2"`
	// Who the notification was sent to, relative to the requestor: everyone, you, or others.
	Audience string `json:"-"`
}

// @Description NotificationAuditEntry represents a user view or dismissal audit state record.
type NotificationAuditEntry struct {
	// The user identifier who read or dismissed the notification.
	UserID string `json:"userId" example:"admin@soc.local"`
	// Indicates whether this user has read the notification.
	IsRead bool `json:"isRead" example:"true"`
	// The timestamp when this user read the notification.
	ReadAt *time.Time `json:"readAt,omitempty" example:"2026-08-17T12:05:00Z"`
	// Indicates whether this user has dismissed the notification.
	IsDismissed bool `json:"isDismissed" example:"false"`
	// The timestamp when this user dismissed the notification.
	DismissedAt *time.Time `json:"dismissedAt,omitempty" example:"2026-08-17T12:10:00Z"`
}

// @Description NotificationListResponse contains the list of notifications and truncation metadata.
type NotificationListResponse struct {
	// List of notifications matching the query.
	Notifications []*NotificationRecord `json:"notifications"`
	// Indicates whether the notification list was truncated because additional notifications were available beyond the limit.
	Truncated bool `json:"truncated" example:"false"`
	// The total count of notifications returned in this response.
	Count int `json:"count" example:"500"`
}
