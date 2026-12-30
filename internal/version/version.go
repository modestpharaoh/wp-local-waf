package version

// ServiceVersion is injected at build time from the root SERVICE_VERSION file via -ldflags.
var ServiceVersion = "v1.0.0-dev"
