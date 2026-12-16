module tlsforge

go 1.27.4

require (
	github.com/andybalholm/brotli v1.3.0
	github.com/bogdanfinn/fhttp v0.7.3
	github.com/bogdanfinn/quic-go-utls v0.0.0
	github.com/bogdanfinn/utls v1.8.2-barnius
	github.com/klauspost/compress v1.21.0
	golang.org/x/net v0.65.0
)

require (
	github.com/molecule-man/go-brrr v1.2.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

replace (
	github.com/bogdanfinn/quic-go-utls => ./third_party/quic-go-utls
	github.com/bogdanfinn/utls => ./third_party/utls
)
