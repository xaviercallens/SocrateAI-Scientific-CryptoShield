/* Functions named bad_ have a conditional move from memory; those named ok_ do not. */
#define F(name, ...) .globl name; .type name, %function; name: __VA_ARGS__; ret; .size name, . - name
	.text
F(bad_base, cmovz (%rdi), %rax)
F(bad_stack, cmovb 8(%rsp), %eax)
F(bad_index, cmovnp (%rdi,%rsi,2), %ax)
F(bad_relative, cmovg ok_data(%rip), %r9)
F(bad_segment, cmovs %fs:8, %rax)
F(bad_unknown, .byte 0x06)
F(bad_after_return, ret; cmovo (%rdi), %rax)
F(ok_loaded_first, mov (%rdi), %rcx; cmovz %rcx, %rax)
F(ok_other, setz (%rdi); fcmove %st(1), %st; adc (%rdi), %rax; vpblendvb %ymm0, (%rdi), %ymm0, %ymm0)
#define BAD 0x0f, 0x44, 0x07 /* cmovz (%rdi), %eax */
/* An image of bytes: a table that reads like a move, and code that only a branch reaches.  --data names both. */
ok_data: .byte BAD
bad_reached: .byte BAD
	ret
	.globl ok_entry
	.type ok_entry, %function
ok_entry: jne bad_reached
	ret
	.section .note.GNU-stack, "", %progbits
