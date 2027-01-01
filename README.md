# Flash

1. Initial setup is already completed with a working ROM.
2. Reboot into recovery using the latest available version (older recoveries do not support kernel 6.6).
3. Untick "Unmount vendor" before flashing the AnyKernel3 ZIP.
4. To change kernel, reflash the full ROM: data is preserved, except on stock ROM which rewrites both A/B partitions and formats data; this restores the partitions modified by AnyKernel3.
5. If stuck in an unrecoverable bootloop, reflash full stock (data is not preserved) or, if a backup is available, restore for aosp or stock via fastboot flash `super.img`, `boot.img`, `vendor_boot.img` and `dtbo.img` (data is preserved), returning the Rom to normal; this also works for stock.
6. AnyKernel updates must be done from recovery; Manager update soon.
