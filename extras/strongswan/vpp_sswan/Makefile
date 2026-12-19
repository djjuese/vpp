# the directory to the strongSwan sources
SWANDIR?=${CURDIR}/../../../build-root/build-vpp-native/external/sswan
# location of config.h
CONFIGH=$(SWANDIR)/config.h
# default install prefix: /usr/local or /usr
PREFIX?=/usr
LIBDIR?=$(if $(wildcard $(PREFIX)/lib64/ipsec),lib64,lib)
# location of the installed strongSwan libraries
SWANLIBS=$(PREFIX)/$(LIBDIR)/ipsec/
# location of the strongSwan plugins
SWANPLUGINS=$(PREFIX)/$(LIBDIR)/ipsec/plugins
# location of the strongSwan archive
SWANARCHIVE=${CURDIR}/../../../build/external/downloads
# default install configuration files:
PREFIX_SYS_CONF?=/etc
# target location of the plugin config snippet: $(PREFIX)/etc/strongswan.d/charon/ or /etc/strongswan.d/charon/
PLUGINCONF=$(PREFIX_SYS_CONF)/strongswan.d/charon/
# location of the VPP libraries
VPPLIBS?=$(if $(wildcard $(CURDIR)/../../../build-root/install-vpp-native/vpp/lib64),$(CURDIR)/../../../build-root/install-vpp-native/vpp/lib64,$(CURDIR)/../../../build-root/install-vpp-native/vpp/lib/x86_64-linux-gnu)
# the directory to the VPP headers
VPPDIR?=$(CURDIR)/../../../build-root/install-vpp-native/vpp/include

TARGET=libstrongswan-kernel-vpp.so

# strongSwan version (supports 5.9.x and 6.x including 6.2.0)
VERSION_SSWAN?=6.2.0
SSWAN_VERSION_PARTS=$(subst ., ,$(VERSION_SSWAN))

CFLAGS=-O2 -g -Wall -Wextra -Wno-unused-parameter -fpic

CFLAGS_I=-include $(CONFIGH) \
	-I$(SWANDIR)/src/libstrongswan \
	-I$(SWANDIR)/src/libcharon \
	-DSTRONGSWAN_VERSION_MAJOR=$(word 1,$(SSWAN_VERSION_PARTS)) \
	-DSTRONGSWAN_VERSION_MINOR=$(word 2,$(SSWAN_VERSION_PARTS)) \
	-DSTRONGSWAN_VERSION_PATCH=$(word 3,$(SSWAN_VERSION_PARTS))

LDFLAGS= -lvppinfra \
	-lvlibapi \
	-lsvm \
	-lvppapiclient

VERSION_VPP=$(shell (dpkg -s vpp 2>/dev/null | grep Version) | grep -Po '(?<=Version: )\d\d.\d\d')

# check if VPP is installed
ifneq ($(shell test "$(shell ldconfig -p | grep vppinfra.so | awk 'NR==1{print $$1;}')" && echo "yes"), yes)
# check if VPPDIR exists
ifeq ($(shell test -d $(VPPDIR) && echo "yes"), yes)
	CFLAGS_I += -I$(VPPDIR)
endif
# check if VPPLIBS exists
ifeq ($(shell test -d $(VPPLIBS) && echo "yes"), yes)
	LDFLAGS += -L$(VPPLIBS)
	LDFLAGS += -Wl,-rpath=$(VPPLIBS)
endif
endif

SOURCES=$(wildcard *.c)
OBJECTS=$(SOURCES:.c=.o)

all: pull-swan install-swan $(TARGET)

pull-swan:
	@if [ -d "${SWANDIR}" ]; then \
	  rm -rf ${SWANDIR} ; \
	fi
	@if ! [ -f "${SWANARCHIVE}/strongswan-${VERSION_SSWAN}.tar.gz" ]; then \
	  curl -o ${SWANARCHIVE}/strongswan-${VERSION_SSWAN}.tar.gz -LO https://github.com/strongswan/strongswan/archive/${VERSION_SSWAN}.tar.gz; \
	fi
	@if ! [ -d "${CURDIR}/../../../build-root/build-vpp-native/external/" ]; then \
	  mkdir ${CURDIR}/../../../build-root/build-vpp-native/external; \
	fi
	tar -zxof ${SWANARCHIVE}/strongswan-${VERSION_SSWAN}.tar.gz -C ${CURDIR}/../../../build-root/build-vpp-native/external/
	mv ${CURDIR}/../../../build-root/build-vpp-native/external/strongswan-${VERSION_SSWAN} ${SWANDIR}
	cd ${SWANDIR} && ./autogen.sh
	cd ${SWANDIR} && ./configure --prefix=${PREFIX} --sysconfdir=${PREFIX_SYS_CONF} --enable-libipsec --enable-systemd --enable-swanctl --disable-gmp --enable-openssl

install-swan:
	@if ! [ -f "${SWANDIR}/configure" ]; then \
	  echo "SSWAN not downloaded, please run "make" or "make pull-swan" first." ; \
	  exit 1 ; \
	fi
	cd ${SWANDIR} && $(MAKE) -j$(nproc)
	cd ${SWANDIR} && sudo $(MAKE) install

# check if VPP is installed
ifneq ($(shell test "$(shell ldconfig -p | grep vppinfra.so | awk 'NR==1{print $$1;}')" && echo "yes"), yes)
	$(info INFO: Not found installed VPP - checking if locally VPP exists)
# check if VPPDIR exists
ifneq ($(shell test -d $(VPPDIR) && echo "yes"), yes)
	$(error ERROR: Not found installed VPP and locally VPP - please install or build)
else
# check if VPPLIBS exists
ifneq ($(shell test -d $(VPPLIBS) && echo "yes"), yes)
	$(error ERROR: directory $(VPPLIBS) - doesn't exists, please compile VPP before build this)
else
	$(info INFO: Found locally VPP)
endif
endif
else
	$(info INFO: Found installed VPP in version: $(VERSION_VPP))
endif

plugin: $(TARGET)

$(TARGET): $(OBJECTS)
	gcc $(CFLAGS) -shared -DPIC $(OBJECTS) $(LDFLAGS) -Wl,-soname -Wl,$(TARGET) -o $@

%.o: %.c
	gcc $(CFLAGS) $(CFLAGS_I) -c $< -o $@

install:
	mkdir -p $(SWANPLUGINS) $(PLUGINCONF)
	cp $(TARGET) $(SWANPLUGINS)/$(TARGET)
	cp kernel-vpp.conf $(PLUGINCONF)

clean:
	rm -f ${SWANARCHIVE}/strongswan-${VERSION_SSWAN}.tar.gz
	rm -rf ${SWANDIR}
	rm -f *.so *.o

.PHONY: clean install all
