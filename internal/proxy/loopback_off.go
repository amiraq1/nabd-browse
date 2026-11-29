//go:build !nbrowse_testloopback

package proxy

// loopbackAllowedForTests is false in every production build (design §8.5 البند 6).
const loopbackAllowedForTests = false
