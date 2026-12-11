#!/usr/bin/env python3
"""Read v2 startup drive adapter and watchdog counters using exact ARM offsets."""
from report_si34_boot_recovery import SCALARS,main
SCALARS['']+=['watchdog_feed_calls','native_path_rejections']
if __name__=='__main__':main()
