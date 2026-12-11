ROOT := $(abspath ../..)
TOOLCHAIN ?= $(ROOT)/boot/deps/toolchain/usr/bin/arm-none-eabi-
CC := $(TOOLCHAIN)gcc
OUT ?= $(ROOT)/boot/build/compressed
FLAGS := -std=c11 -Os -mcpu=arm926ej-s -marm -ffreestanding -fno-builtin -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-stack-protector -ffunction-sections -fdata-sections -fstack-usage -DZ7_SFX -Wall -Wextra -I. -Ifreestanding -Ivendor/7zip
FLAGS += $(STAGE_FLAGS)
DEPFLAGS := -MMD -MP
OBJECTS := $(OUT)/pn_compressed.o $(OUT)/crc32.o $(OUT)/memory.o $(OUT)/LzmaDec.o $(OUT)/Sha256.o
ifneq ($(strip $(STAGE_FLAGS)),)
OBJECTS += $(OUT)/stage_record.o
endif
DEPS := $(OBJECTS:.o=.d)
.PHONY: all
all: $(OUT)/decoder.elf $(OUT)/decoder.bin
$(OUT):
	mkdir -p $@
$(OBJECTS): Makefile
$(OUT)/%.o: %.c | $(OUT)
	$(CC) $(FLAGS) $(DEPFLAGS) -c $< -o $@
$(OUT)/stage_record.o: ../src/stage_record.c | $(OUT)
	$(CC) $(FLAGS) $(DEPFLAGS) -c $< -o $@
$(OUT)/LzmaDec.o: vendor/7zip/LzmaDec.c | $(OUT)
	$(CC) $(FLAGS) $(DEPFLAGS) -c $< -o $@
$(OUT)/Sha256.o: vendor/7zip/Sha256.c | $(OUT)
	$(CC) $(FLAGS) $(DEPFLAGS) -c $< -o $@
$(OUT)/decoder.elf: $(OBJECTS) component.ld
	$(CC) -nostdlib -mcpu=arm926ej-s -marm -Wl,--gc-sections,-T,component.ld,-Map,$(OUT)/decoder.map $(OBJECTS) -lgcc -o $@
	$(TOOLCHAIN)size $@
	$(TOOLCHAIN)nm -u $@
$(OUT)/decoder.bin: $(OUT)/decoder.elf
	$(TOOLCHAIN)objcopy -O binary $< $@

-include $(DEPS)
