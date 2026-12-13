.syntax unified
.text
.arm
.global arm_add
.type arm_add,%function
arm_add:
    add r0, r0, r1
    bx lr
.size arm_add, .-arm_add
.word 1234
.thumb
.thumb_func
.global thumb_add
.type thumb_add,%function
thumb_add:
    adds r0, r0, r1
    bx lr
.size thumb_add, .-thumb_add
.arm
.global arm_sub
.type arm_sub,%function
arm_sub:
    sub r0, r0, r1
    bx lr
.size arm_sub, .-arm_sub
