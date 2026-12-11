    .file "model_transport.S"
    .syntax unified
    .cpu arm926ej-s
    .arm
    .text
    .align 2
    .global pnr_model_transport
    .type pnr_model_transport, %function
pnr_model_transport:
    /* A model can intercept this explicit lower-sector boundary. Without
       that integration the service fails; it never fabricates success. */
    mvn r0, #1
    bx lr
    .size pnr_model_transport, .-pnr_model_transport
    .section .note.GNU-stack,"",%progbits
