#ifndef __LOONGARCH_REGS_H__
#define __LOONGARCH_REGS_H__

/*
 * Minimal LoongArch pt_regs layout for libbpf PT_REGS_* macros when
 * __TARGET_ARCH_loongarch is defined. The in-tree vmlinux.h was generated
 * from an x86 BTF and does not contain struct user_pt_regs.
 * See: arch/loongarch/include/uapi/asm/ptrace.h in the kernel.
 */
struct user_pt_regs {
	unsigned long regs[32];
	unsigned long lo;
	unsigned long hi;
	unsigned long scr;
};

#endif /* __LOONGARCH_REGS_H__ */
