/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Copyright (C) 2026 ZackBeal */
/* getcontext / swapcontext / setcontext for the guest, run directly on the guest
 * side (no %fs switch): they swap stacks, which the import side stack can't follow.
 * We keep our own register layout inside the Linux ucontext_t, after uc_stack
 * (offset 40 = uc_mcontext); the guest only touches uc_link/uc_stack itself.
 *   40 rbx  48 rbp  56 r12  64 r13  72 r14  80 r15  88 rsp  96 rip
 *  104 rdi 112 rsi 120 rdx 128 rcx 136 r8  144 r9  152 mxcsr(4) 156 x87 cw(2)
 */
        .text
        .globl slx_getcontext
slx_getcontext:
        mov %rbx, 40(%rdi)
        mov %rbp, 48(%rdi)
        mov %r12, 56(%rdi)
        mov %r13, 64(%rdi)
        mov %r14, 72(%rdi)
        mov %r15, 80(%rdi)
        lea 8(%rsp), %rax
        mov %rax, 88(%rdi)
        mov (%rsp), %rax
        mov %rax, 96(%rdi)
        movq $0, 104(%rdi)
        stmxcsr 152(%rdi)
        fnstcw 156(%rdi)
        xor %eax, %eax
        ret

        .globl slx_setcontext
slx_setcontext:
        ldmxcsr 152(%rdi)
        fldcw 156(%rdi)
        mov 40(%rdi), %rbx
        mov 48(%rdi), %rbp
        mov 56(%rdi), %r12
        mov 64(%rdi), %r13
        mov 72(%rdi), %r14
        mov 80(%rdi), %r15
        mov 88(%rdi), %rsp
        mov 96(%rdi), %rax
        push %rax                       /* resume address */
        mov 112(%rdi), %rsi
        mov 120(%rdi), %rdx
        mov 128(%rdi), %rcx
        mov 136(%rdi), %r8
        mov 144(%rdi), %r9
        mov 104(%rdi), %rdi
        xor %eax, %eax
        ret

/* int swapcontext(ucontext_t* save, const ucontext_t* load) */
        .globl slx_swapcontext
slx_swapcontext:
        mov %rbx, 40(%rdi)
        mov %rbp, 48(%rdi)
        mov %r12, 56(%rdi)
        mov %r13, 64(%rdi)
        mov %r14, 72(%rdi)
        mov %r15, 80(%rdi)
        lea 8(%rsp), %rax
        mov %rax, 88(%rdi)
        mov (%rsp), %rax
        mov %rax, 96(%rdi)
        movq $0, 104(%rdi)
        stmxcsr 152(%rdi)
        fnstcw 156(%rdi)
        mov %rsi, %rdi
        jmp slx_setcontext

/* A makecontext'd function returned: continue with uc_link (kept in %rbx). */
        .globl slx_ctx_exit
slx_ctx_exit:
        test %rbx, %rbx
        jz 1f
        mov %rbx, %rdi
        jmp slx_setcontext
1:      ud2

        .section .note.GNU-stack,"",%progbits
