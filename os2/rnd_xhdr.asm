; os2/rnd_xhdr.asm -- room for the extra RANDOM.SYS device headers.
;
; The kernel reaches each header in a driver's chain through a 16:16
; pointer whose selector is the driver's 16-bit data selector.  Drv32
; ends the 16-bit view of object 1 at _Data16End (0024h in RANDOM.map),
; so a header placed in the 32-bit _BSS (002FCh+) lies past that end.
; Contributing to _HEADER16, linked immediately after Drv32.lib(header),
; puts these headers at 0020h..007Fh, ahead of _DATA16 and _Data16End.
;
; The bytes are zero here; rnd_d32_strat.c fills each slot from Header
; at the first INIT, then links it.  RND_XHDR_MAX and RND_XHDR_SIZE in
; rnd_d32_strat.c must match the 3 x 20h reserved below.

        .386p

_HEADER16 segment word public use16 'DATA'
        public  RndXHdr
RndXHdr db      3 * 20h dup (0)
_HEADER16 ends

DGROUP  group   _HEADER16

        end
