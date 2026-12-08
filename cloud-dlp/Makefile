.PHONY: build verify benchmark demo
build:
	cd frontend && npm run build
verify: build
	cd frontend && npm test
	python3 -m scripts.verify
	python3 -m backend.benchmark
benchmark:
	python3 -m backend.benchmark
demo: build
	python3 -m backend.app seed
	python3 -m backend.app serve
