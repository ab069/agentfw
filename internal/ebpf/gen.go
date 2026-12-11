//go:build linux && !noebpf

package ebpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror" -target bpfel agentfw ../../bpf/agentfw.bpf.c -- -I../../bpf
