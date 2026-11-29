//go:build !nbrowse_dev_bypass

package egress

// devBypassAvailable is false in every production build.
const devBypassAvailable = false
