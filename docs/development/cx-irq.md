# First-generation CX interrupt timing

The 6.4.0.74 guest maps the low exception page to SRAM. PL190 raises
IRQ19 from the periodic SP804. Its vector uses a short ARM trampoline in
that page. A timer high-level interrupt service routine (HISR) runs on a
different stack from an ordinary task and cannot suspend as a task.

In the model the page descriptor and PL190 handler were correct at the
instruction abort. Comparing the ARM vectors in SRAM with the guest table
showed the timer HISR entry address overwriting the second trampoline
instruction. The scheduler tried to unlink the HISR as a task. The task's
list link has the same offset as the HISR's entry point.

The adapters affect only two drivers.

- The log request uses a zero timeout for its lock, queue and acknowledgement
  in HISR context. The original driver still performs each operation and
  returns the actual result. Queueing a request does not confirm closure.
- Two existing shutdown delays use the periodic counter in HISR context.
  The logger still performs the log request before its delay. Each delay
  counts the requested number of counter reloads. A stopped counter or a
  poll limit takes the stalled path. No timer is reprogrammed or acknowledged.

Ordinary tasks keep their original timeouts and scheduler calls. The general
RTOS, interrupt vector, RTC counter and reset decision remain unchanged.
For local tests, use the private guest work directory from [W35](W35.md).

```sh
export PYTHONPATH=tools:host
python3 -m cx_guest.check_log_request "$WORK"
python3 -m cx_guest.check_irq_delay "$WORK"
```

The ARM tests cover log errors, task forwarding, reload counts, a disabled
counter and a stalled counter. For an integrated check use the linked
`pn_cx_delay_done` and `pn_cx_delay_stalled` symbols as PC watches.
A request must show a completed delay before counting it as a timing pass.
