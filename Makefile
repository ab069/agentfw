.PHONY: vmlinux generate build test demo demo-files clean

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

demo-files:
	go build -tags noebpf -o bin/agentfw-landlock ./cmd/agentfw
	sh demo/file_reads.sh "$(CURDIR)/bin/agentfw-landlock"

clean:
	rm -rf bin/ bpf/vmlinux.h internal/ebpf/*_bpfel.go internal/ebpf/*_bpfel.o
