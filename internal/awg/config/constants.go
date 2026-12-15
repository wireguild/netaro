package config

const (
	tokenDisabled               = "disabled"
	tokenInterface              = "interface"
	fieldContentPaddingAddition = "ContentPaddingAddition"
	fieldDNS                    = "DNS"
	fieldPreUp                  = "PreUp"
	fieldPostUp                 = "PostUp"
	fieldPreDown                = "PreDown"
	fieldPostDown               = "PostDown"
)

// Field names used to read and write AmneziaWG configuration.
const (
	FieldAllowedIPs          = "AllowedIPs"
	FieldAddress             = "Address"
	FieldPublicKey           = "PublicKey"
	FieldPresharedKey        = "PresharedKey"
	FieldPrivateKey          = "PrivateKey"
	FieldListenPort          = "ListenPort"
	FieldEndpoint            = "Endpoint"
	FieldPersistentKeepalive = "PersistentKeepalive"
	FieldHeaderProtectionKey = "HeaderProtectionKey"
	FieldRekeyAfterTime      = "RekeyAfterTime"
	FieldRandomTrailers      = "RandomTrailers"
	FieldDisableCookies      = "DisableCookies"
)
