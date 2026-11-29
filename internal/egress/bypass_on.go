//go:build nbrowse_dev_bypass

package egress

// devBypassAvailable is true only for -tags nbrowse_dev_bypass (development and tests; never shipped).
const devBypassAvailable = true
