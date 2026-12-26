# The Go half of the iOS app in ios/dogPhone: a static library and its header,
# in a directory for each platform, ios/dogPhone/lib/<Xcode's platform name>.
# Needs Xcode with the iOS SDKs.

PROG := dogphone
GO := go
include ../../utils/Makefile.common
-include ../algs-env.mk
-include algs-libs.mk

# The oldest iOS the app runs on; the same as in the Xcode project.
IOS_MIN := 17.0
LIB := ../../ios/dogPhone/lib

.DEFAULT_GOAL := lib
.PHONY: lib slice

lib: generate
	$(MAKE) slice PLATFORM=iphoneos TRIPLE=arm64-apple-ios$(IOS_MIN)
	$(MAKE) slice PLATFORM=iphonesimulator TRIPLE=arm64-apple-ios$(IOS_MIN)-simulator

slice:
	mkdir -p $(LIB)/$(PLATFORM)
	CGO_ENABLED=1 GOOS=ios GOARCH=arm64 \
	CC="$$(xcrun --sdk $(PLATFORM) -f clang) -isysroot $$(xcrun --sdk $(PLATFORM) --show-sdk-path) -target $(TRIPLE)" \
	   $(GO) build -trimpath -ldflags='-s -w' -buildmode=c-archive -o $(LIB)/$(PLATFORM)/libdogphone.a .
	cp module.modulemap $(LIB)/$(PLATFORM)/
