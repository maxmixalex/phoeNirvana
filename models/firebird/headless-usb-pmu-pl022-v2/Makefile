FLAGS := -g -O3 -Wall -I..
OUTPUT := phoe-harness

TOOLCHAIN_ARCH = $(shell LANG=C $(CC) -v 2>&1 | awk '/Target:(.*)/{ print $$2 }' | cut -d- -f1)
TRANSLATION_ENABLED ?= TRUE
SUPPORT_LINUX ?= TRUE

ifeq "$(TOOLCHAIN_ARCH)" ""
    $(error Could not determine the toolchain architecture, please specify manually)
endif

ifeq "$(TRANSLATION_ENABLED)" "TRUE"
    ifneq "$(filter i%86,$(TOOLCHAIN_ARCH))" ""
        ASMSOURCES += ../core-usb-pmu-pl022-v2/asmcode_x86.S
        CSOURCES += ../core-usb-pmu-pl022-v2/translation_x86.c
    else ifeq "$(TOOLCHAIN_ARCH)" "x86_64"
        ASMSOURCES += ../core-usb-pmu-pl022-v2/asmcode_x86_64.S
        CSOURCES += ../core-usb-pmu-pl022-v2/asmcode.c ../core-usb-pmu-pl022-v2/translate_x86_64.c
    else ifneq "$(filter arm%,$(TOOLCHAIN_ARCH))" ""
        ASMSOURCES += ../core-usb-pmu-pl022-v2/asmcode_arm.S
        CSOURCES += ../core-usb-pmu-pl022-v2/asmcode.c
        CPPSOURCES += ../core-usb-pmu-pl022-v2/translate_arm.cpp
    else ifeq "$(TOOLCHAIN_ARCH)" "aarch64"
        ASMSOURCES += ../core-usb-pmu-pl022-v2/asmcode_aarch64.S
        CSOURCES += ../core-usb-pmu-pl022-v2/asmcode.c
        CPPSOURCES += ../core-usb-pmu-pl022-v2/translate_aarch64.cpp
    else
        $(error Unknown architecture $(TOOLCHAIN_ARCH))
    endif
else
    CSOURCES += ../core-usb-pmu-pl022-v2/asmcode.c
    FLAGS += -DNO_TRANSLATION
endif

ifeq "$(SUPPORT_LINUX)" "TRUE"
    FLAGS += -DSUPPORT_LINUX
endif

CFLAGS += -std=c11 $(FLAGS)
CXXFLAGS += -std=c++11 $(FLAGS)
LFLAGS +=
LIBS := -lz

CSOURCES   += ../core-usb-pmu-pl022-v2/armsnippets_loader.c ../core-usb-pmu-pl022-v2/casplus.c ../core-usb-pmu-pl022-v2/des.c ../core-usb-pmu-pl022-v2/disasm.c ../core-usb-pmu-pl022-v2/gdbstub.c \
              ../core-usb-pmu-pl022-v2/interrupt.c ../core-usb-pmu-pl022-v2/lcd.c ../core-usb-pmu-pl022-v2/link.c ../core-usb-pmu-pl022-v2/mem.c ../core-usb-pmu-pl022-v2/misc.c \
              ../core-usb-pmu-pl022-v2/mmu.c ../core-usb-pmu-pl022-v2/schedule.c ../core-usb-pmu-pl022-v2/serial.c ../core-usb-pmu-pl022-v2/sha256.c ../core-usb-pmu-pl022-v2/usb.c ../core-usb-pmu-pl022-v2/usblink.c \
              ../core-usb-pmu-pl022-v2/os/os-linux.c

CPPSOURCES += ../core-usb-pmu-pl022-v2/arm_interpreter.cpp ../core-usb-pmu-pl022-v2/coproc.cpp ../core-usb-pmu-pl022-v2/cpu.cpp ../core-usb-pmu-pl022-v2/debug.cpp ../core-usb-pmu-pl022-v2/emu.cpp \
              ../core-usb-pmu-pl022-v2/flash.cpp ../core-usb-pmu-pl022-v2/gif.cpp ../core-usb-pmu-pl022-v2/thumb_interpreter.cpp ../core-usb-pmu-pl022-v2/usblink_queue.cpp main.cpp \
              ../core-usb-pmu-pl022-v2/keypad.cpp ../core-usb-pmu-pl022-v2/cx2.cpp ../core-usb-pmu-pl022-v2/usb_cx2.cpp ../core-usb-pmu-pl022-v2/usblink_cx2.cpp ../core-usb-pmu-pl022-v2/fieldparser.cpp

OBJS = $(patsubst %.S, %.o, $(ASMSOURCES))
OBJS += $(patsubst %.c, %.o, $(CSOURCES))
OBJS += $(patsubst %.cpp, %.o, $(CPPSOURCES))

all: $(OUTPUT)

main.o: ../model_profile.h

%.o: %.S Makefile
	$(CC) -c $(CFLAGS) $< -o $@

%.o: %.c Makefile
	$(CC) -c $(CFLAGS) $< -o $@

%.o: %.cpp Makefile
	$(CXX) -c $(CXXFLAGS) $< -o $@

$(OUTPUT): $(OBJS)
	$(CXX) $(CXXFLAGS) $(LFLAGS) $^ $(LIBS) -o $@

clean:
	rm -f $(OBJS) $(OUTPUT)
