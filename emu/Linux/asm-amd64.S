	.file	"asm-Linux-amd64.S"
	.text

/*
 * umult(ulong m1, ulong m2, ulong *hi)
 */

	.type	umult,@function
	.global	umult
umult:
	pushq	%rbp
	movq	%rsp, %rbp
	pushq	%rbx  /* not %rsi ? */

	movq	16(%rbp), %rax
	movq	24(%rbp), %rbx
	mulq	%rbx
	movq	32(%rbp), %rbx
	movq	%rdx, (%rbx)

	popq	%rbx
	popq	%rbp
	ret
	.type	FPsave,@function
	.global	FPsave
FPsave:
	pushq	%rbp
	movq	%rsp, %rbp
	subq	$528, %rsp
	andq	$-16, %rsp
	fxsave	(%rsp)
	movq	%rdi, %rdx
	movq	%rsp, %rsi
	movq	%rdx, %rdi
	movl	$64, %ecx
	rep movsq
	leave
	ret

	.type	FPrestore,@function
	.global	FPrestore
FPrestore:
	pushq	%rbp
	movq	%rsp, %rbp
	subq	$528, %rsp
	andq	$-16, %rsp
	movq	%rdi, %rsi
	movq	%rsp, %rdi
	movl	$64, %ecx
	rep movsq
	fxrstor	(%rsp)
	leave
	ret
	.type	_tas,@function
	.globl	_tas
_tas:
	movl	$1, %eax
	xchgl	%eax, 0(%rdi)		/* rdi has the first argument to a function */
	ret

