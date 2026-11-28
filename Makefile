# Rahyab core — build targets. Requires Go >= 1.27.
# Android/iOS bindings need gomobile at the version pinned in go.mod:
#   V=$(go list -m -f '{{.Version}}' golang.org/x/mobile); go install golang.org/x/mobile/cmd/{gomobile,gobind}@$V; gomobile init

VERSION ?= 0.1.0-dev
LDFLAGS := -s -w -X main.version=$(VERSION)
# Android 15+ devices with 16 KB pages (and Google Play) need 16 KB-aligned ELF segments.
ANDROID_LDFLAGS := -extldflags=-Wl,-z,max-page-size=16384
OUT     := dist

.PHONY: all test race fuzz vet cli cli-all android ios windows-dll linux-so clean

all: vet test cli

test:
	go test -count=1 ./...

race:
	CGO_ENABLED=1 go test -race -count=1 ./...

# Short fuzzing of every parser that reads network or catalog input
# (FUZZTIME=5m for a longer run). Crashers land in */testdata/fuzz and
# become regression tests.
FUZZTIME ?= 20s
FUZZ_TARGETS = strategy:FuzzParseLine tlsx:FuzzParseClientHello tlsx:FuzzFragmentRecord \
	tlsx:FuzzParseMarkers quicx:FuzzParseInitial dnsx:FuzzParseAnswer update:FuzzVerify
fuzz:
	@for t in $(FUZZ_TARGETS); do echo "== $$t"; \
	  go test ./$${t%%:*} -run '^$$' -fuzz "^$${t#*:}\$$" -fuzztime $(FUZZTIME) || exit 1; done

vet:
	gofmt -l . | (! grep .) && go vet ./...
	for t in windows/amd64 darwin/arm64 android/arm64; do \
		GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 go vet $$(go list ./... | grep -v cbridge) || exit 1; done

cli:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(OUT)/rahyab ./cmd/rahyab

cli-all:
	for t in linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64; do \
		ext=""; [ "$${t%/*}" = windows ] && ext=".exe"; \
		GOOS=$${t%/*} GOARCH=$${t#*/} CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" \
			-o $(OUT)/rahyab-$${t%/*}-$${t#*/}$$ext ./cmd/rahyab || exit 1; done

# Android: rahyab.aar (+ sources jar). -androidapi 24 = the app's minSdk.
android:
	mkdir -p $(OUT)
	gomobile bind -target=android/arm64,android/arm,android/amd64 -androidapi 24 -trimpath -ldflags "$(LDFLAGS) $(ANDROID_LDFLAGS)" \
		-javapkg=app.rahyab -o $(OUT)/rahyab.aar ./mobile

# iOS + macOS: Rahyab.xcframework (Network Extension: pass the utun fd to StartTUN).
ios:
	mkdir -p $(OUT)
	gomobile bind -target=ios,iossimulator,macos -trimpath -ldflags "$(LDFLAGS)" \
		-prefix=RH -o $(OUT)/Rahyab.xcframework ./mobile

# Windows desktop: rahyab.dll + rahyab.h (needs a mingw-w64 C compiler).
windows-dll:
	GOOS=windows GOARCH=amd64 CGO_ENABLED=1 CC=x86_64-w64-mingw32-gcc \
		go build -buildmode=c-shared -trimpath -ldflags "-s -w" -o $(OUT)/rahyab.dll ./cbridge

linux-so:
	CGO_ENABLED=1 go build -buildmode=c-shared -trimpath -ldflags "-s -w" -o $(OUT)/librahyab.so ./cbridge

clean:
	rm -rf $(OUT)
