// SPDX-License-Identifier: Apache-2.0
// Original Bao Linux i386 GNU2 TLSDESC thunk. EAX holds the descriptor on
// entry and the offset from the thread pointer (%gs:0) on return. Preserve
// every other general register, x87/MXCSR and the XSAVE vector state: the C
// lookup's first use per thread enters glibc allocation and copy routines.
//
// Fast path: the calling thread's record, published in bao_tls_cache at the
// index tls.c's cache_index computes, gives the block without a call,
// spilling only ECX, EDX and ESI. It clobbers the flags, as compilers allow
// for a TLSDESC call. A missing or foreign entry takes the full-save path,
// which preserves the flags too and whose C lookup publishes the record.
// BaoThread is {tp, data} at offsets 0 and 4.
.text
.p2align 4
.globl bao_tls_thunk
.type bao_tls_thunk, @function
bao_tls_thunk:
    .cfi_startproc
    pushl %ecx
    .cfi_adjust_cfa_offset 4
    pushl %edx
    .cfi_adjust_cfa_offset 4
    pushl %esi
    .cfi_adjust_cfa_offset 4
    movl %gs:0, %edx
    movl %edx, %ecx
    shrl $12, %ecx
    movl %edx, %esi
    shrl $23, %esi
    xorl %esi, %ecx
    andl $4095, %ecx
    call 1f
1:  .cfi_adjust_cfa_offset 4
    popl %esi
    .cfi_adjust_cfa_offset -4
    addl $_GLOBAL_OFFSET_TABLE_+[.-1b], %esi
    movl bao_tls_cache@GOTOFF(%esi,%ecx,4), %esi
    testl %esi, %esi
    jz 7f
    cmpl (%esi), %edx
    jne 7f
    movl 4(%eax), %eax
    addl 4(%esi), %eax
    subl %edx, %eax
    popl %esi
    .cfi_adjust_cfa_offset -4
    popl %edx
    .cfi_adjust_cfa_offset -4
    popl %ecx
    .cfi_adjust_cfa_offset -4
    ret
    .cfi_adjust_cfa_offset 12
7:  popl %esi
    .cfi_adjust_cfa_offset -4
    popl %edx
    .cfi_adjust_cfa_offset -4
    popl %ecx
    .cfi_adjust_cfa_offset -4
    pushl %ebp
    .cfi_def_cfa_offset 8
    .cfi_offset %ebp, -8
    movl %esp, %ebp
    .cfi_def_cfa_register %ebp
    pushfl
    pushl %ebx
    .cfi_offset %ebx, -16
    pushl %ecx
    pushl %edx
    pushl %esi
    .cfi_offset %esi, -28
    pushl %edi
    .cfi_offset %edi, -32
    pushl %eax                      // the descriptor, at -28(%ebp)
    call 1f
1:  popl %ebx
    addl $_GLOBAL_OFFSET_TABLE_+[.-1b], %ebx
    movl bao_tls_state_size@GOTOFF(%ebx), %esi
    testl %esi, %esi
    jnz 4f
    // Probe once. Sizes are idempotent, so racing first calls agree.
    pushl %ebx                      // CPUID clobbers the GOT pointer
    movl $512, %esi
    movl $1, %eax
    cpuid
    btl $27, %ecx
    jnc 3f
    xorl %ecx, %ecx
    xgetbv
    andl $0xe4, %eax
    movl %eax, %edi
    movl $576, %esi
    pushl $2                        // the state component, at (%esp)
2:  movl (%esp), %ecx
    btl %ecx, %edi
    jnc 5f
    movl $0xd, %eax
    cpuid
    addl %ebx, %eax
    cmpl %eax, %esi
    cmovbl %eax, %esi
5:  incl (%esp)
    cmpl $8, (%esp)
    jb 2b
    addl $4, %esp
3:  popl %ebx
    movl %esi, bao_tls_state_size@GOTOFF(%ebx)
4:  movl -28(%ebp), %edi
    subl %esi, %esp
    andl $-64, %esp
    cmpl $512, %esi
    je 6f
    // XRSTOR rejects a standard-form header with nonzero reserved bytes.
    xorl %ecx, %ecx
    .irp i,0,4,8,12,16,20,24,28,32,36,40,44,48,52,56,60
    movl %ecx, 512+\i(%esp)
    .endr
    // x87, SSE, AVX, opmask and ZMM_Hi256; never AMX tile data.
    movl $0xe7, %eax
    xorl %edx, %edx
    xsave (%esp)
    subl $16, %esp
    movl %edi, (%esp)
    call bao_tls_lookup@PLT
    addl $16, %esp
    subl %gs:0, %eax
    movl %eax, %esi
    movl $0xe7, %eax
    xorl %edx, %edx
    xrstor (%esp)
    movl %esi, %eax
    jmp 8f
6:  fxsave (%esp)
    subl $16, %esp
    movl %edi, (%esp)
    call bao_tls_lookup@PLT
    addl $16, %esp
    subl %gs:0, %eax
    fxrstor (%esp)
8:  leal -24(%ebp), %esp
    popl %edi
    popl %esi
    popl %edx
    popl %ecx
    popl %ebx
    popfl
    popl %ebp
    .cfi_def_cfa %esp, 4
    ret
    .cfi_endproc
.size bao_tls_thunk, .-bao_tls_thunk

// With glibc static TLS, bao_tls_use_static repoints every descriptor here
// and stores the block's constant thread-pointer offset in its argument.
.text
.p2align 4
.globl bao_tls_static_resolver
.type bao_tls_static_resolver, @function
bao_tls_static_resolver:
    .cfi_startproc
    movl 4(%eax), %eax
    ret
    .cfi_endproc
.size bao_tls_static_resolver, .-bao_tls_static_resolver

.bss
.p2align 2
.type bao_tls_state_size, @object
bao_tls_state_size:
    .zero 4
.size bao_tls_state_size, 4
.section .note.GNU-stack,"",@progbits
