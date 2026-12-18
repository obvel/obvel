.PHONY: test clippy wasm-node wasm-web verify bloom build all

test:
	cargo test --workspace

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

wasm-node:
	wasm-pack build crates/stealth-wasm --target nodejs --release --out-dir ../../verify-ton/wasm-pkg

wasm-web:
	wasm-pack build crates/stealth-wasm --target web --release --out-dir ../../miniapp/src/wasm

verify: wasm-node
	cd verify-ton && node verify.mjs && node tvm-sandbox.mjs

bloom: wasm-node
	node scripts/build-bloom.mjs

build: wasm-web
	cd miniapp && npm run build

all: clippy test verify build
