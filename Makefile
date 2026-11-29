CC_WIN32 ?= i686-w64-mingw32-gcc
CC_HOST  ?= cc

CFLAGS_COMMON = -std=c11 -O2 -Wall -Wextra -Werror -Iinclude
CFLAGS_WIN32  = $(CFLAGS_COMMON) -D_WIN32_WINNT=0x0601
LDFLAGS_WIN32 = -shared -static-libgcc -Wl,--enable-stdcall-fixup -lws2_32 -lsecur32 -lcrypt32 -lbcrypt

CORE_SRCS = src/sich_zlib.c src/sich_cmdset.c src/sich_sanitizer.c src/sich_ed25519.c src/sich_config.c
DLL_SRCS  = $(CORE_SRCS) src/sich_tls.c src/sich_nat_relay.c src/dllmain.c

.PHONY: all prod lab host-tests win32-tests clean

all: prod lab win32-tests

build:
	@mkdir -p build

prod: build
	$(CC_WIN32) $(CFLAGS_WIN32) -DSICH_ALLOW_LOCAL_LAB=0 $(DLL_SRCS) exports/gw_server.def $(LDFLAGS_WIN32) -o build/GW_Server.dll

lab: build
	$(CC_WIN32) $(CFLAGS_WIN32) -DSICH_ALLOW_LOCAL_LAB=1 $(DLL_SRCS) exports/gw_server.def $(LDFLAGS_WIN32) -o build/GW_Server_lab.dll

host-tests: build
	$(CC_HOST) $(CFLAGS_COMMON) -DSICH_ALLOW_LOCAL_LAB=1 $(CORE_SRCS) tests/test_core.c -o build/test_core
	./build/test_core

win32-tests: build prod lab
	$(CC_WIN32) $(CFLAGS_WIN32) -DSICH_ALLOW_LOCAL_LAB=1 $(CORE_SRCS) tests/test_core.c -static-libgcc -o build/test_core.exe
	$(CC_WIN32) $(CFLAGS_WIN32) -DSICH_ALLOW_LOCAL_LAB=1 tests/test_win32_dll.c -static-libgcc -lws2_32 -o build/test_win32_dll.exe

clean:
	rm -rf build
