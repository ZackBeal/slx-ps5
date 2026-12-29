/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 ZackBeal */
/* slx: switching between the guest (Soloist, Linux TCB in %fs) and the host
 * (FreeBSD or PS5 libc, its own TCB in %fs). rdfsbase/wrfsbase are disabled on
 * the PS5, so %fs changes through sysarch(AMD64_SET_FSBASE) (~1 us).
 *
 * Guest TCB layout (glibc tcbhead_t at offset 0, our fields from 0x800):
 *   0x000 self   0x010 self   0x028 stack guard   0x030 pointer guard
 *   0x800 host fsbase value          0x808 side-stack depth
 *   0x810 guest errno (Linux numbers) 0x818 import index of the current call
 *   0x820 side stack of return addresses (SLX_DEPTH entries)
 */
#define SYS_sysarch 165
#include "slx_limits.h"
#define AMD64_SET_FSBASE 129
#define T_HOSTFS 0x800
#define T_DEPTH 0x808
#define T_IDX 0x818
#define T_STACK 0x820

        .text

/* Every import stub is: mov $index, %r11d; jmp slx_import_entry.
 * In: guest %fs, guest args in registers/stack, return address at (%rsp). */
        .globl slx_import_entry
slx_import_entry:
        push %rax                       /* varargs: %al = vector register count */
        push %rdi
        push %rsi
        push %rdx
        push %rcx
        push %r8
        push %r9
        push %r11
        mov %fs:0, %rax                 /* guest TCB */
        mov %r11, T_IDX(%rax)
        mov T_DEPTH(%rax), %rcx
        cmp $SLX_SIDE_STACK, %rcx
        jae .Lbad_side_depth
        mov 64(%rsp), %rdx              /* caller's return address */
        mov %rdx, T_STACK(%rax,%rcx,8)
        inc %rcx
        mov %rcx, T_DEPTH(%rax)
        lea slx_import_return(%rip), %rdx
        mov %rdx, 64(%rsp)              /* return to us, not the caller */
        lea T_HOSTFS(%rax), %rsi        /* &host fsbase */
        mov $AMD64_SET_FSBASE, %edi
        mov $SYS_sysarch, %eax
        syscall                         /* FreeBSD: CF set + rax=errno on failure */
        jc .Lbad_fs_switch
        sub $136, %rsp                  /* align stack for call + save xmm0..xmm7 */
        movaps %xmm0, 0(%rsp)
        movaps %xmm1, 16(%rsp)
        movaps %xmm2, 32(%rsp)
        movaps %xmm3, 48(%rsp)
        movaps %xmm4, 64(%rsp)
        movaps %xmm5, 80(%rsp)
        movaps %xmm6, 96(%rsp)
        movaps %xmm7, 112(%rsp)
        call slx_pre_call               /* host side: errno in, bookkeeping */
        movaps 0(%rsp), %xmm0
        movaps 16(%rsp), %xmm1
        movaps 32(%rsp), %xmm2
        movaps 48(%rsp), %xmm3
        movaps 64(%rsp), %xmm4
        movaps 80(%rsp), %xmm5
        movaps 96(%rsp), %xmm6
        movaps 112(%rsp), %xmm7
        add $136, %rsp
        pop %r11
        pop %r9
        pop %r8
        pop %rcx
        pop %rdx
        pop %rsi
        pop %rdi
        pop %rax
        lea slx_impl(%rip), %r10
        jmp *(%r10,%r11,8)

/* The implementation returned here (host %fs). Keep rax/rdx/xmm0/xmm1. */
slx_import_return:
        /* frame: 0 xmm0, 16 xmm1, 32 pad, 40 rdx, 48 rax, 56 return-address slot */
        sub $8, %rsp
        push %rax
        push %rdx
        sub $40, %rsp
        movdqu %xmm0, (%rsp)
        movdqu %xmm1, 16(%rsp)
        mov %rax, %rdi                  /* return value, for tracing */
        call slx_post_call              /* returns guest TCB; errno out */
        test %rax, %rax
        jz .Lbad_side_depth
        mov T_DEPTH(%rax), %rcx
        test %rcx, %rcx
        jz .Lbad_side_depth
        cmp $SLX_SIDE_STACK, %rcx
        ja .Lbad_side_depth
        dec %rcx
        mov %rcx, T_DEPTH(%rax)
        mov T_STACK(%rax,%rcx,8), %rdx
        mov %rdx, 56(%rsp)              /* return address -> top slot */
        mov %rax, %rsi                  /* &tcb[0] holds the TCB address */
        mov $AMD64_SET_FSBASE, %edi
        mov $SYS_sysarch, %eax
        syscall                         /* FreeBSD: CF set + rax=errno on failure */
        jc .Lbad_fs_switch
        movdqu (%rsp), %xmm0
        movdqu 16(%rsp), %xmm1
        add $40, %rsp
        pop %rdx
        pop %rax
        ret                             /* to the guest caller */

/* Stop before an out-of-bounds side-stack access. SIGILL uses the existing
 * crash handler whether the failure happened with guest or host FS. */
.Lbad_side_depth:
        ud2

/* A failed %fs switch leaves us in the wrong address space: fail closed. */
.Lbad_fs_switch:
        mov %eax, slx_fs_switch_err(%rip)
        ud2

/* uint64_t slx_call_guest(void* fn, void* tcb, uint64_t a, b, c, d)
 * Host -> guest: run fn(a, b, c, d) with the guest TCB in %fs, then switch back. */
        .globl slx_call_guest
slx_call_guest:
        push %rbx
        push %r12
        push %r13
        push %r14
        push %r15
        mov %rdi, %rbx                  /* fn */
        mov %rsi, %r12                  /* tcb */
        mov %rdx, %r13
        mov %rcx, %r14
        mov %r8, %r15
        push %r9                        /* d */
        sub $8, %rsp                    /* keep 16-byte alignment */
        mov %r12, %rsi
        mov $AMD64_SET_FSBASE, %edi
        mov $SYS_sysarch, %eax
        syscall
        jc .Lbad_fs_switch
        mov %r13, %rdi
        mov %r14, %rsi
        mov %r15, %rdx
        mov 8(%rsp), %rcx
        xor %eax, %eax
        call *%rbx
        mov %rax, %r13                  /* result */
        lea T_HOSTFS(%r12), %rsi
        mov $AMD64_SET_FSBASE, %edi
        mov $SYS_sysarch, %eax
        syscall
        jc .Lbad_fs_switch
        mov %r13, %rax
        add $16, %rsp
        pop %r15
        pop %r14
        pop %r13
        pop %r12
        pop %rbx
        ret

/* uint64_t slx_call_guest5(void* fn, void* tcb, a, b, c, d, e): same with a 5th argument */
        .globl slx_call_guest5
slx_call_guest5:
        push %rbx
        push %r12
        push %r13
        push %r14
        push %r15
        mov %rdi, %rbx
        mov %rsi, %r12
        mov %rdx, %r13
        mov %rcx, %r14
        mov %r8, %r15
        push %r9                        /* d */
        push 56(%rsp)                   /* e: 8(%rsp) on entry, +48 after six pushes */
        mov %r12, %rsi
        mov $AMD64_SET_FSBASE, %edi
        mov $SYS_sysarch, %eax
        syscall
        jc .Lbad_fs_switch
        mov %r13, %rdi
        mov %r14, %rsi
        mov %r15, %rdx
        mov 8(%rsp), %rcx
        mov (%rsp), %r8
        xor %eax, %eax
        call *%rbx
        mov %rax, %r13
        lea T_HOSTFS(%r12), %rsi
        mov $AMD64_SET_FSBASE, %edi
        mov $SYS_sysarch, %eax
        syscall
        jc .Lbad_fs_switch
        mov %r13, %rax
        add $16, %rsp
        pop %r15
        pop %r14
        pop %r13
        pop %r12
        pop %rbx
        ret

/* void slx_enter_guest(void* entry, void* tcb, void* sp)
 * Start the guest at its ELF entry (_start) on a prepared Linux process stack. */
        .globl slx_enter_guest
slx_enter_guest:
        mov %rdi, %rbx
        mov %rdx, %r12
        mov $AMD64_SET_FSBASE, %edi
        mov $SYS_sysarch, %eax
        syscall
        jc .Lbad_fs_switch
        mov %r12, %rsp
        xor %edx, %edx                  /* rtld_fini = NULL */
        xor %ebp, %ebp
        jmp *%rbx

        .section .note.GNU-stack,"",%progbits
