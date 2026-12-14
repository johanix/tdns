module tdns-oldcli

go 1.27

replace (
	github.com/johanix/tdns/v2 => ../../v2
	github.com/johanix/tdns/v2/algorithms => ../../v2/algorithms
	github.com/johanix/tdns/v2/cache => ../../v2/cache
	github.com/johanix/tdns/v2/cli => ../../v2/cli
	github.com/johanix/tdns/v2/core => ../../v2/core
	github.com/johanix/tdns/v2/edns0 => ../../v2/edns0
	github.com/johanix/tdns/v2/imr => ../../v2/imr
)

require (
	github.com/johanix/tdns/v2 v2.0.0-00010101000000-000000000000
	github.com/johanix/tdns/v2/algorithms v0.0.0-00010101000000-000000000000
	github.com/johanix/tdns/v2/cli v0.0.0-00010101000000-000000000000
	github.com/johanix/tdns/v2/core v0.0.0-20251215204415-08e1f7d4ef39
	github.com/spf13/cobra v1.10.2
	github.com/spf13/viper v1.16.0
)

require (
	github.com/c-bata/go-prompt v0.2.6 // indirect
	github.com/chzyer/readline v0.0.0-20180603132655-2972be24d48e // indirect
	github.com/cloudflare/circl v1.6.3 // indirect
	github.com/cpuguy83/go-md2man/v2 v2.0.6 // indirect
	github.com/fsnotify/fsnotify v1.6.0 // indirect
	github.com/gabriel-vasile/mimetype v1.4.3 // indirect
	github.com/go-playground/locales v0.14.1 // indirect
	github.com/go-playground/universal-translator v0.18.1 // indirect
	github.com/go-playground/validator/v10 v10.22.1 // indirect
	github.com/gookit/color v1.5.4 // indirect
	github.com/gookit/goutil v0.6.15 // indirect
	github.com/gorilla/mux v1.8.1 // indirect
	github.com/hashicorp/hcl v1.0.0 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/johanix/dnssec-algorithms v0.0.0-20261111143226-7198849ded4b // indirect
	github.com/johanix/tdns/v2/cache v0.0.0-20251209183459-2d9962c12f9f // indirect
	github.com/johanix/tdns/v2/edns0 v0.0.0-00010101000000-000000000000 // indirect
	github.com/johanix/tdns/v2/imr v0.0.0-00010101000000-000000000000 // indirect
	github.com/johanix/tdns/v2/xfr v0.0.0-00010101000000-000000000000 // indirect
	github.com/leodido/go-urn v1.4.0 // indirect
	github.com/magiconair/properties v1.8.7 // indirect
	github.com/mattn/go-colorable v0.1.12 // indirect
	github.com/mattn/go-isatty v0.0.14 // indirect
	github.com/mattn/go-runewidth v0.0.9 // indirect
	github.com/mattn/go-sqlite3 v1.14.52 // indirect
	github.com/mattn/go-tty v0.0.3 // indirect
	github.com/miekg/dns v1.1.70 // indirect
	github.com/mitchellh/mapstructure v1.5.0 // indirect
	github.com/pelletier/go-toml/v2 v2.0.8 // indirect
	github.com/pkg/term v1.2.0-beta.2 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/quic-go/quic-go v0.59.1 // indirect
	github.com/rivo/uniseg v0.4.7 // indirect
	github.com/russross/blackfriday/v2 v2.1.0 // indirect
	github.com/ryanuber/columnize v2.1.2+incompatible // indirect
	github.com/spf13/afero v1.9.5 // indirect
	github.com/spf13/cast v1.5.1 // indirect
	github.com/spf13/jwalterweatherman v1.1.0 // indirect
	github.com/spf13/pflag v1.0.9 // indirect
	github.com/subosito/gotenv v1.4.2 // indirect
	github.com/xo/terminfo v0.0.0-20220910002029-abceb7e1c41e // indirect
	go.yaml.in/yaml/v3 v3.0.4 // indirect
	golang.org/x/crypto v0.52.0 // indirect
	golang.org/x/mod v0.35.0 // indirect
	golang.org/x/net v0.55.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
	golang.org/x/sys v0.45.0 // indirect
	golang.org/x/term v0.43.0 // indirect
	golang.org/x/text v0.37.0 // indirect
	golang.org/x/tools v0.44.0 // indirect
	gopkg.in/ini.v1 v1.67.0 // indirect
	gopkg.in/natefinch/lumberjack.v2 v2.0.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
	zgo.at/acidtab v1.1.0 // indirect
	zgo.at/runewidth v0.1.0 // indirect
	zgo.at/termtext v1.5.0 // indirect
)

replace github.com/miekg/dns => github.com/johanix/dns v1.1.72-johanix.6

replace github.com/johanix/tdns/v2/xfr => ../../v2/xfr
