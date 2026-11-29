//go:build nbrowse_testloopback

package proxy

// loopbackAllowedForTests is true only in builds made with
// -tags nbrowse_testloopback (isolated test builds).
const loopbackAllowedForTests = true
