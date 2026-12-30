package ebpf

//go:generate bpf2go -cc $BPF_CLANG -strip $BPF_STRIP -target amd64,arm64 -type waf_config -type lpm_key_v4 -type lpm_key_v6 -type ban_entry -type stats_counter -type drop_event bpf ../../../bpf/xdp_waf.c -- -O2 -g -Wall -Werror -I/usr/include/x86_64-linux-gnu -I../../../bpf/headers
