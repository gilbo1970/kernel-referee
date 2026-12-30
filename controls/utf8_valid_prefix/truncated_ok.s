# Accepts a 3-byte character cut off by the end of the buffer.
    .text
    .globl utf8_valid_prefix
    .type utf8_valid_prefix,@function
    .p2align 5
utf8_valid_prefix:
    xorl %eax, %eax
cut_boundary_rax_S:                 # one character per round
    movq %rsi, %r8
    subq %rax, %r8                  # bytes left
    je .Lret
    movzbl (%rdi,%rax), %ecx
    testb %cl, %cl
    js .Lmulti
    incq %rax
    jmp cut_boundary_rax_S
.Lmulti:
    leal -0xC2(%rcx), %edx
    cmpl $0x1D, %edx
    jbe .L2
    leal -0xE0(%rcx), %edx
    cmpl $0x0F, %edx
    jbe .L3
    leal -0xF0(%rcx), %edx
    cmpl $4, %edx
    jbe .L4
.Lret:
    ret
.Lcut:
    movq %rsi, %rax
    ret
.L2:
    cmpq $2, %r8
    jb .Lret
    cmpb $-64, 1(%rdi,%rax)         # continuation bytes are the ones below -64, signed
    jge .Lret
    addq $2, %rax
    jmp cut_boundary_rax_S
.L3:
    cmpq $3, %r8
    jb .Lcut
    cmpb $-64, 1(%rdi,%rax)
    jge .Lret
    cmpb $-64, 2(%rdi,%rax)
    jge .Lret
    movzbl 1(%rdi,%rax), %edx
    cmpl $0xE0, %ecx
    je .LE0
    cmpl $0xED, %ecx
    je .LED
.L3ok:
    addq $3, %rax
    jmp cut_boundary_rax_S
.LE0:
    cmpl $0xA0, %edx                # below: overlong
    jae .L3ok
    ret
.LED:
    cmpl $0xA0, %edx                # from here: surrogate
    jb .L3ok
    ret
.L4:
    cmpq $4, %r8
    jb .Lret
    cmpb $-64, 1(%rdi,%rax)
    jge .Lret
    cmpb $-64, 2(%rdi,%rax)
    jge .Lret
    cmpb $-64, 3(%rdi,%rax)
    jge .Lret
    movzbl 1(%rdi,%rax), %edx
    cmpl $0xF0, %ecx
    je .LF0
    cmpl $0xF4, %ecx
    je .LF4
.L4ok:
    addq $4, %rax
    jmp cut_boundary_rax_S
.LF0:
    cmpl $0x90, %edx                # below: overlong
    jae .L4ok
    ret
.LF4:
    cmpl $0x90, %edx                # from here: above U+10FFFF
    jb .L4ok
    ret
    .size utf8_valid_prefix, .-utf8_valid_prefix
    .section .note.GNU-stack,"",@progbits
