# AVX2, 32 bytes per step; the tail is one overlapping load that ends at buf+n.
# Inputs under 32 bytes fall back to a byte loop.
    .text
    .globl find_byte
    .type find_byte,@function
find_byte:
    cmpq $32, %rsi
    jb .Lsmall
    vmovd %edx, %xmm0
    vpbroadcastb %xmm0, %ymm0
    leaq -32(%rsi), %rcx        # last valid start of a 32-byte load
    xorl %eax, %eax
    .p2align 5
.Lloop:
    vpcmpeqb (%rdi,%rax), %ymm0, %ymm1
    vpmovmskb %ymm1, %r8d
    testl %r8d, %r8d
    jnz .Lhit
    addq $32, %rax
    cmpq %rcx, %rax
    jbe .Lloop
    cmpq %rsi, %rax
    je .Lnone
    movq %rcx, %rax
    vpcmpeqb (%rdi,%rax), %ymm0, %ymm1
    vpmovmskb %ymm1, %r8d
    testl %r8d, %r8d
    jz .Lnone
.Lhit:
    tzcntl %r8d, %r8d
    addq %r8, %rax
    vzeroupper
    ret
.Lnone:
    movq %rsi, %rax
    vzeroupper
    ret
.Lsmall:
    xorl %eax, %eax
.Lb:
    cmpq %rsi, %rax
    je .Lr
    cmpb %dl, (%rdi,%rax)
    je .Lr
    incq %rax
    jmp .Lb
.Lr:
    ret
    .size find_byte, .-find_byte
    .section .note.GNU-stack,"",@progbits
