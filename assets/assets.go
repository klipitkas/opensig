// Package assets embeds the public icons and link preview for the signing studio.
package assets

import "embed"

//go:embed icon.svg favicon.ico apple-touch-icon.png studio-card.png
var Studio embed.FS
