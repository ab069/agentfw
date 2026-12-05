.PHONY: vmlinux generate build test demo clean

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

generate: vmlinux
	go generate ./internal/ebpf/...

build:
	go build -o bin/agentfw ./cmd/agentfw

test:
	go test -v -race ./...

demo:
	node demo/run_demo.mjs

clean:
	rm -rf bin/ bpf/vmlinux.h internal/ebpf/*_bpfel.go internal/ebpf/*_bpfel.o
