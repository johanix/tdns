module github.com/johanix/tdns/v2/externaldb

go 1.27

replace (
	github.com/johanix/tdns/v2 => ../
	github.com/johanix/tdns/v2/algorithms => ../algorithms
	github.com/johanix/tdns/v2/cache => ../cache
	github.com/johanix/tdns/v2/core => ../core
	github.com/johanix/tdns/v2/edns0 => ../edns0
	github.com/johanix/tdns/v2/imr => ../imr
)

replace github.com/miekg/dns => github.com/johanix/dns v1.1.72-johanix.6

require (
	github.com/go-sql-driver/mysql v1.9.3
	github.com/johanix/tdns/v2 v2.0.0-00010101000000-000000000000
	github.com/miekg/dns v1.1.70
)

require (
	filippo.io/edwards25519 v1.1.1 // indirect
	github.com/cloudflare/circl v1.6.3 // indirect
	github.com/fsnotify/fsnotify v1.6.0 // indirect
	github.com/gabriel-vasile/mimetype v1.4.3 // indirect
	github.com/go-playground/locales v0.14.1 // indirect
	github.com/go-playground/universal-translator v0.18.1 // indirect
	github.com/go-playground/validator/v10 v10.22.1 // indirect
	github.com/gookit/color v1.5.4 // indirect
	github.com/gookit/goutil v0.6.15 // indirect
	github.com/gorilla/mux v1.8.1 // indirect
	github.com/hashicorp/hcl v1.0.0 // indirect
	github.com/johanix/dnssec-algorithms v0.0.0-20261111143226-7198849ded4b // indirect
	github.com/johanix/tdns/v2/algorithms v0.0.0-00010101000000-000000000000 // indirect
	github.com/johanix/tdns/v2/cache v0.0.0-00010101000000-000000000000 // indirect
	github.com/johanix/tdns/v2/core v0.0.0-00010101000000-000000000000 // indirect
	github.com/johanix/tdns/v2/edns0 v0.0.0-00010101000000-000000000000 // indirect
	github.com/johanix/tdns/v2/imr v0.0.0-00010101000000-000000000000 // indirect
	github.com/johanix/tdns/v2/xfr v0.0.0-00010101000000-000000000000 // indirect
	github.com/leodido/go-urn v1.4.0 // indirect
	github.com/magiconair/properties v1.8.7 // indirect
	github.com/mattn/go-sqlite3 v1.14.52 // indirect
	github.com/mitchellh/mapstructure v1.5.0 // indirect
	github.com/pelletier/go-toml/v2 v2.0.8 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.59.1 // indirect
	github.com/spf13/afero v1.9.5 // indirect
	github.com/spf13/cast v1.5.1 // indirect
	github.com/spf13/jwalterweatherman v1.1.0 // indirect
	github.com/spf13/pflag v1.0.6 // indirect
	github.com/spf13/viper v1.16.0 // indirect
	github.com/subosito/gotenv v1.4.2 // indirect
	github.com/xo/terminfo v0.0.0-20220910002029-abceb7e1c41e // indirect
	golang.org/x/crypto v0.57.0 // indirect
	golang.org/x/mod v0.41.0 // indirect
	golang.org/x/net v0.58.0 // indirect
	golang.org/x/sync v0.23.0 // indirect
	golang.org/x/sys v0.48.0 // indirect
	golang.org/x/text v0.42.0 // indirect
	golang.org/x/tools v0.49.0 // indirect
	gopkg.in/ini.v1 v1.67.0 // indirect
	gopkg.in/natefinch/lumberjack.v2 v2.0.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)

replace github.com/johanix/tdns/v2/xfr => ../xfr
