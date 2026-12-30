# One wrong instruction in the 256-byte ASCII loop hides errors in 32 of its bytes. An earlier
# version of the random tests missed this; the proof did not.
    .text
    .globl utf8_valid_prefix
    .type utf8_valid_prefix,@function
    .p2align 5
utf8_valid_prefix:
    xorl %eax, %eax
    cmpq $35, %rsi
    jb cut_boundary_rax_S
    vmovdqa .LT1(%rip), %ymm8
    vmovdqa .LT2(%rip), %ymm9
    vmovdqa .LT3(%rip), %ymm10
    vmovdqa .L0F(%rip), %ymm11
    vmovdqa .LE(%rip), %ymm12
    vmovdqa .LF(%rip), %ymm13
    vmovdqa .L80(%rip), %ymm14
    vmovdqu (%rdi), %ymm0           # first block: nothing before it
    vperm2i128 $0x08, %ymm0, %ymm0, %ymm4
    vpalignr $15, %ymm4, %ymm0, %ymm1
    vpalignr $14, %ymm4, %ymm0, %ymm2
    vpalignr $13, %ymm4, %ymm0, %ymm3
    vpsrlw $4, %ymm1, %ymm4
    vpand %ymm11, %ymm4, %ymm4
    vpshufb %ymm4, %ymm8, %ymm4          # high half of the previous byte
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm9, %ymm1        # low half of the previous byte
    vpand %ymm1, %ymm4, %ymm4
    vpsrlw $4, %ymm0, %ymm1
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm10, %ymm1       # high half of this byte
    vpand %ymm1, %ymm4, %ymm4
    vpsubusb %ymm12, %ymm2, %ymm2
    vpsubusb %ymm13, %ymm3, %ymm3
    vpor %ymm2, %ymm3, %ymm3
    vpand %ymm14, %ymm3, %ymm3         # 0x80 where a 3rd or 4th byte is due
    vpxor %ymm3, %ymm4, %ymm5
    vptest %ymm5, %ymm5
    jnz .Lplain
    movl $32, %eax
cut_viable_rax_V:
    leaq 128(%rax), %rcx
    cmpq %rsi, %rcx
    ja cut_viable_rax_V32
    vmovdqu (%rdi,%rax), %ymm0
    vpor 32(%rdi,%rax), %ymm0, %ymm0
    vpor 64(%rdi,%rax), %ymm0, %ymm0
    vpor 96(%rdi,%rax), %ymm0, %ymm0
    vptest %ymm14, %ymm0
    jz .Lascii
.Lfull:
    vmovdqu (%rdi,%rax), %ymm0
    vmovdqu -1(%rdi,%rax), %ymm1
    vmovdqu -2(%rdi,%rax), %ymm2
    vmovdqu -3(%rdi,%rax), %ymm3
    vpsrlw $4, %ymm1, %ymm4
    vpand %ymm11, %ymm4, %ymm4
    vpshufb %ymm4, %ymm8, %ymm4          # high half of the previous byte
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm9, %ymm1        # low half of the previous byte
    vpand %ymm1, %ymm4, %ymm4
    vpsrlw $4, %ymm0, %ymm1
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm10, %ymm1       # high half of this byte
    vpand %ymm1, %ymm4, %ymm4
    vpsubusb %ymm12, %ymm2, %ymm2
    vpsubusb %ymm13, %ymm3, %ymm3
    vpor %ymm2, %ymm3, %ymm3
    vpand %ymm14, %ymm3, %ymm3         # 0x80 where a 3rd or 4th byte is due
    vpxor %ymm3, %ymm4, %ymm5
    vmovdqa %ymm5, %ymm7
    vmovdqu 32(%rdi,%rax), %ymm0
    vmovdqu 31(%rdi,%rax), %ymm1
    vmovdqu 30(%rdi,%rax), %ymm2
    vmovdqu 29(%rdi,%rax), %ymm3
    vpsrlw $4, %ymm1, %ymm4
    vpand %ymm11, %ymm4, %ymm4
    vpshufb %ymm4, %ymm8, %ymm4          # high half of the previous byte
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm9, %ymm1        # low half of the previous byte
    vpand %ymm1, %ymm4, %ymm4
    vpsrlw $4, %ymm0, %ymm1
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm10, %ymm1       # high half of this byte
    vpand %ymm1, %ymm4, %ymm4
    vpsubusb %ymm12, %ymm2, %ymm2
    vpsubusb %ymm13, %ymm3, %ymm3
    vpor %ymm2, %ymm3, %ymm3
    vpand %ymm14, %ymm3, %ymm3         # 0x80 where a 3rd or 4th byte is due
    vpxor %ymm3, %ymm4, %ymm5
    vpor %ymm5, %ymm7, %ymm7
    vmovdqu 64(%rdi,%rax), %ymm0
    vmovdqu 63(%rdi,%rax), %ymm1
    vmovdqu 62(%rdi,%rax), %ymm2
    vmovdqu 61(%rdi,%rax), %ymm3
    vpsrlw $4, %ymm1, %ymm4
    vpand %ymm11, %ymm4, %ymm4
    vpshufb %ymm4, %ymm8, %ymm4          # high half of the previous byte
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm9, %ymm1        # low half of the previous byte
    vpand %ymm1, %ymm4, %ymm4
    vpsrlw $4, %ymm0, %ymm1
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm10, %ymm1       # high half of this byte
    vpand %ymm1, %ymm4, %ymm4
    vpsubusb %ymm12, %ymm2, %ymm2
    vpsubusb %ymm13, %ymm3, %ymm3
    vpor %ymm2, %ymm3, %ymm3
    vpand %ymm14, %ymm3, %ymm3         # 0x80 where a 3rd or 4th byte is due
    vpxor %ymm3, %ymm4, %ymm5
    vpor %ymm5, %ymm7, %ymm7
    vmovdqu 96(%rdi,%rax), %ymm0
    vmovdqu 95(%rdi,%rax), %ymm1
    vmovdqu 94(%rdi,%rax), %ymm2
    vmovdqu 93(%rdi,%rax), %ymm3
    vpsrlw $4, %ymm1, %ymm4
    vpand %ymm11, %ymm4, %ymm4
    vpshufb %ymm4, %ymm8, %ymm4          # high half of the previous byte
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm9, %ymm1        # low half of the previous byte
    vpand %ymm1, %ymm4, %ymm4
    vpsrlw $4, %ymm0, %ymm1
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm10, %ymm1       # high half of this byte
    vpand %ymm1, %ymm4, %ymm4
    vpsubusb %ymm12, %ymm2, %ymm2
    vpsubusb %ymm13, %ymm3, %ymm3
    vpor %ymm2, %ymm3, %ymm3
    vpand %ymm14, %ymm3, %ymm3         # 0x80 where a 3rd or 4th byte is due
    vpxor %ymm3, %ymm4, %ymm5
    vpor %ymm5, %ymm7, %ymm7
    vptest %ymm7, %ymm7
    jnz cut_viable_rax_V32
    addq $128, %rax
    jmp cut_viable_rax_V
.Lascii:
    cmpb $0xBF, -1(%rdi,%rax)       # a character cut by the block edge needs the full check
    ja .Lfull
    cmpb $0xDF, -2(%rdi,%rax)
    ja .Lfull
    cmpb $0xEF, -3(%rdi,%rax)
    ja .Lfull
    addq $128, %rax
    jmp cut_boundary_rax_min3_A
cut_boundary_rax_min3_A:                 # inside a long ASCII run: 256 bytes per round
    leaq 256(%rax), %rcx
    cmpq %rsi, %rcx
    ja cut_viable_rax_V
    vmovdqu (%rdi,%rax), %ymm0
    vpor 32(%rdi,%rax), %ymm0, %ymm0
    vpor 64(%rdi,%rax), %ymm0, %ymm0
    vpor 96(%rdi,%rax), %ymm0, %ymm0
    vmovdqu 128(%rdi,%rax), %ymm1
    vpor 160(%rdi,%rax), %ymm1, %ymm1
    vpand 192(%rdi,%rax), %ymm1, %ymm1
    vpor 224(%rdi,%rax), %ymm1, %ymm1
    vpor %ymm1, %ymm0, %ymm0
    vptest %ymm14, %ymm0
    jnz cut_viable_rax_V
    addq $256, %rax
    jmp cut_boundary_rax_min3_A
cut_viable_rax_V32:                 # 32 bytes per round: the end, or the search for the bad block
    leaq 32(%rax), %rcx
    cmpq %rsi, %rcx
    ja .Ltail
    vmovdqu (%rdi,%rax), %ymm0
    vmovdqu -1(%rdi,%rax), %ymm1
    vmovdqu -2(%rdi,%rax), %ymm2
    vmovdqu -3(%rdi,%rax), %ymm3
    vpsrlw $4, %ymm1, %ymm4
    vpand %ymm11, %ymm4, %ymm4
    vpshufb %ymm4, %ymm8, %ymm4          # high half of the previous byte
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm9, %ymm1        # low half of the previous byte
    vpand %ymm1, %ymm4, %ymm4
    vpsrlw $4, %ymm0, %ymm1
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm10, %ymm1       # high half of this byte
    vpand %ymm1, %ymm4, %ymm4
    vpsubusb %ymm12, %ymm2, %ymm2
    vpsubusb %ymm13, %ymm3, %ymm3
    vpor %ymm2, %ymm3, %ymm3
    vpand %ymm14, %ymm3, %ymm3         # 0x80 where a 3rd or 4th byte is due
    vpxor %ymm3, %ymm4, %ymm5
    vptest %ymm5, %ymm5
    jnz cut_viable_rax_R
    addq $32, %rax
    jmp cut_viable_rax_V32
.Ltail:                             # the last 32 bytes, overlapping what is done
    leaq -32(%rsi), %rax
cut_viable_rax_left32_L:
    vmovdqu (%rdi,%rax), %ymm0
    vmovdqu -1(%rdi,%rax), %ymm1
    vmovdqu -2(%rdi,%rax), %ymm2
    vmovdqu -3(%rdi,%rax), %ymm3
    vpsrlw $4, %ymm1, %ymm4
    vpand %ymm11, %ymm4, %ymm4
    vpshufb %ymm4, %ymm8, %ymm4          # high half of the previous byte
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm9, %ymm1        # low half of the previous byte
    vpand %ymm1, %ymm4, %ymm4
    vpsrlw $4, %ymm0, %ymm1
    vpand %ymm11, %ymm1, %ymm1
    vpshufb %ymm1, %ymm10, %ymm1       # high half of this byte
    vpand %ymm1, %ymm4, %ymm4
    vpsubusb %ymm12, %ymm2, %ymm2
    vpsubusb %ymm13, %ymm3, %ymm3
    vpor %ymm2, %ymm3, %ymm3
    vpand %ymm14, %ymm3, %ymm3         # 0x80 where a 3rd or 4th byte is due
    vpxor %ymm3, %ymm4, %ymm5
    vptest %ymm5, %ymm5
    jnz cut_viable_rax_R
    movq %rsi, %rax
cut_viable_rax_R:                   # step back to the start of an unfinished character
    vzeroupper
    cmpb $0xBF, -1(%rdi,%rax)
    ja .Lb1
    cmpb $0xDF, -2(%rdi,%rax)
    ja .Lb2
    cmpb $0xEF, -3(%rdi,%rax)
    ja .Lb3
    jmp cut_boundary_rax_S
.Lb1:
    decq %rax
    jmp cut_boundary_rax_S
.Lb2:
    subq $2, %rax
    jmp cut_boundary_rax_S
.Lb3:
    subq $3, %rax
cut_boundary_rax_S:                 # one character per round
    movq %rsi, %r8
    subq %rax, %r8                  # bytes left
    je .Lret
    cmpq $8, %r8
    jb .Lone
    movabsq $0x8080808080808080, %rdx
    testq %rdx, (%rdi,%rax)
    jne .Lone
    addq $8, %rax
    jmp cut_boundary_rax_S
.Lone:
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
.L2:
    cmpq $2, %r8
    jb .Lret
    cmpb $-64, 1(%rdi,%rax)         # continuation bytes are the ones below -64, signed
    jge .Lret
    addq $2, %rax
    jmp cut_boundary_rax_S
.L3:
    cmpq $3, %r8
    jb .Lret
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
.Lplain:
    vzeroupper
    jmp cut_boundary_rax_S
    .size utf8_valid_prefix, .-utf8_valid_prefix
    .section .note.GNU-stack,"",@progbits
    .section .rodata
    .p2align 5
.LT1:
    .byte 2,2,2,2,2,2,2,2,128,128,128,128,33,1,21,73
    .byte 2,2,2,2,2,2,2,2,128,128,128,128,33,1,21,73
.LT2:
    .byte 231,163,131,131,139,203,203,203,203,203,203,203,203,219,203,203
    .byte 231,163,131,131,139,203,203,203,203,203,203,203,203,219,203,203
.LT3:
    .byte 1,1,1,1,1,1,1,1,230,174,186,186,1,1,1,1
    .byte 1,1,1,1,1,1,1,1,230,174,186,186,1,1,1,1
.L0F:
    .fill 32,1,0x0F
.LE:
    .fill 32,1,0x60                 # 0xE0-0x80: bit 7 survives for leads of 3 and 4
.LF:
    .fill 32,1,0x70                 # 0xF0-0x80: bit 7 survives for leads of 4
.L80:
    .fill 32,1,0x80
