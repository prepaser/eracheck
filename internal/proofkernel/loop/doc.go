// Package loop verifies source-bound FOR execution and return regions.
//
// Its context shares declaration authority with the summary context and owns only loop verification caches.
// Releasing it does not release the catalog.
package loop
