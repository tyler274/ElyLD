.section .text.aligned,"ax",@progbits
.p2align 6
.globl other_fn
other_fn:
  .fill 16, 1, 0x90

.section .note.GNU-stack,"",@progbits
