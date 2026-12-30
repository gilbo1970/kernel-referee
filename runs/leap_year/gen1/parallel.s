# B is a chain: multiply, compare, pick the mask, test, set. Here both answers (y%16==0 and
# y%4==0) are computed while the multiply runs, and the %25 test only picks one of them.
    .text
    .globl leap_year
    .type leap_year,@function
    .p2align 4
leap_year:
    imull $0xC28F5C29, %edi, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    testb $3, %dil
    sete %al
    testb $15, %dil
    sete %dl
    cmpl $171798692, %ecx
    cmovbl %edx, %eax
    ret
    .size leap_year, .-leap_year
    .section .note.GNU-stack,"",@progbits
