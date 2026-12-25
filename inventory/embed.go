// Package inventory embeds the one script `groma inventory` runs on a host.
// It is a plain file so operators can install the same text as an SSH forced
// command.
package inventory

import _ "embed"

// Script is groma-inventory.sh, sent to the host unchanged.
//
//go:embed groma-inventory.sh
var Script string
