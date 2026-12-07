# Open Watcom 2.0 / wmake build for the RANDOM$ / URANDOM$ Drv32 driver.
# Layout and flags follow the IWM32 makefile.wat.
#   wmake -f makefile                 (both drivers)
#   wmake -f makefile OS2TK=D:\OS2TK45
#   wmake -f makefile test            (host test with gcc, optional)

!ifndef WATCOM
WATCOM = $(%WATCOM)
!endif
!ifndef OS2TK
OS2TK = E:\OS2TK45
!endif
!ifndef MINIDDK
MINIDDK = $(OS2TK)\miniddk
!endif
!ifndef DRV32
DRV32 = $(OS2TK)\drv32\kit
!endif

MINIDDK_H = $(MINIDDK)\base\h
MINIDDK_32H = $(MINIDDK)\base32\h
DRV32_H   = $(DRV32)
OS2TK_H   = $(OS2TK)\h
WATCOM_H  = $(WATCOM)\h;$(WATCOM)\h\os2
DRV32LIB  = $(DRV32)\Drv32.lib
KEELIB    = $(MINIDDK)\base32\lib\kee.lib

CC   = wcc386
AS   = wasm
LINK = wlink

INC_R0 = -i=include -i=os2 -i=$(DRV32_H) -i=$(MINIDDK_32H) -i=$(MINIDDK_H) -i=$(OS2TK_H) -i=$(WATCOM_H)

# Same ring-0 flags as IWM32 (no -zu: Drv32 passes addresses of locals).
# -dRND_RING0: rnd_pool.h takes size_t from Dev32lib.h, not <stddef.h>.
CF_R0 = -q -bt=os2 -zq -wx -6s -zp4 -d__OS2__ -d1 -6 -obilmr -s &
        -zp=1 -zl -ei -zff -zgf -fi=Dev32lib.h -dRND_RING0 $(INC_R0)

all: .SYMBOLIC check build\RANDOM.SYS build\URANDOM.SYS

check: .SYMBOLIC
!ifeq WATCOM
    @echo WATCOM is not set.
    @%abort
!endif
    @if not exist $(DRV32_H)\Dev32lib.h echo Missing $(DRV32_H)\Dev32lib.h
    @if not exist $(DRV32LIB) echo Missing $(DRV32LIB)
    @if not exist $(MINIDDK_H)\strategy.h echo Missing $(MINIDDK_H)\strategy.h
    @if not exist $(MINIDDK_32H)\bsekee.h echo Missing $(MINIDDK_32H)\bsekee.h
    @if not exist $(KEELIB) echo Missing $(KEELIB)
    @if not exist obj mkdir obj
    @if not exist build mkdir build

obj\r0_rnd_pool.obj: core\rnd_pool.c include\rnd_pool.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ core\rnd_pool.c
obj\r0_rnd_strat.obj: os2\rnd_d32_strat.c include\rnd_pool.h .AUTODEPEND
    $(CC) $(CF_R0) -fo=$@ os2\rnd_d32_strat.c
obj\r0_rnd_strat_u.obj: os2\rnd_d32_strat.c include\rnd_pool.h .AUTODEPEND
    $(CC) $(CF_R0) -dRND_URANDOM -fo=$@ os2\rnd_d32_strat.c
obj\rnd_xhdr.obj: os2\rnd_xhdr.asm
    $(AS) -q -fo=$@ os2\rnd_xhdr.asm

build\RANDOM.SYS: obj\rnd_xhdr.obj obj\r0_rnd_strat.obj obj\r0_rnd_pool.obj makefile
    @%create obj\random.lnk
    @%append obj\random.lnk name $@
    @%append obj\random.lnk format os2 lx physdevice
    @%append obj\random.lnk option mixed1632,nostub,align=4
    @%append obj\random.lnk option verbose,caseexact,eliminate,nodefaultlibs
    @%append obj\random.lnk option quiet,map=build\RANDOM.map,internalrelocs
    @%append obj\random.lnk option description 'RANDOM$$ ChaCha20 random device'
    @%append obj\random.lnk segment _TEXT PRELOAD CONFORMING IOPL DYNAMIC
    @%append obj\random.lnk segment TYPE DATA SHARED
    @%append obj\random.lnk file $(DRV32LIB)(header)
    @%append obj\random.lnk file obj\rnd_xhdr.obj
    @%append obj\random.lnk file obj\r0_rnd_strat.obj
    @%append obj\random.lnk file obj\r0_rnd_pool.obj
    @%append obj\random.lnk library $(DRV32LIB)
    @%append obj\random.lnk library $(KEELIB)
    @%append obj\random.lnk libpath $(OS2TK)\lib
    $(LINK) @obj\random.lnk

build\URANDOM.SYS: obj\rnd_xhdr.obj obj\r0_rnd_strat_u.obj obj\r0_rnd_pool.obj makefile
    @%create obj\urandom.lnk
    @%append obj\urandom.lnk name $@
    @%append obj\urandom.lnk format os2 lx physdevice
    @%append obj\urandom.lnk option mixed1632,nostub,align=4
    @%append obj\urandom.lnk option verbose,caseexact,eliminate,nodefaultlibs
    @%append obj\urandom.lnk option quiet,map=build\URANDOM.map,internalrelocs
    @%append obj\urandom.lnk option description 'URANDOM$$ ChaCha20 random device'
    @%append obj\urandom.lnk segment _TEXT PRELOAD CONFORMING IOPL DYNAMIC
    @%append obj\urandom.lnk segment TYPE DATA SHARED
    @%append obj\urandom.lnk file $(DRV32LIB)(header)
    @%append obj\urandom.lnk file obj\rnd_xhdr.obj
    @%append obj\urandom.lnk file obj\r0_rnd_strat_u.obj
    @%append obj\urandom.lnk file obj\r0_rnd_pool.obj
    @%append obj\urandom.lnk library $(DRV32LIB)
    @%append obj\urandom.lnk library $(KEELIB)
    @%append obj\urandom.lnk libpath $(OS2TK)\lib
    $(LINK) @obj\urandom.lnk

test: .SYMBOLIC
    @if not exist build mkdir build
    gcc -O2 -std=c99 -Wall -Wextra -Werror -Iinclude -o build\test_rnd.exe core\rnd_pool.c tests\test_rnd.c
    build\test_rnd.exe

clean: .SYMBOLIC
    @if exist obj\*.obj del obj\*.obj
    @if exist obj\*.lnk del obj\*.lnk
    @if exist build\*.SYS del build\*.SYS
    @if exist build\*.map del build\*.map
    @if exist build\test_rnd.exe del build\test_rnd.exe
