#!/bin/sh
#
# Copyright (C) 2018-2024 Ruilin Peng (Nick) <pymumu@gmail.com>.
#
# smartdns is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# smartdns is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

VER="`date +"1.%Y.%m.%d-%H%M"`"
CURR_DIR=$(cd $(dirname $0);pwd)
SMARTDNS_DIR=$CURR_DIR/../..
SMARTDNS_BIN=$SMARTDNS_DIR/src/smartdns
SMARTDNS_CONF=$SMARTDNS_DIR/etc/smartdns/smartdns.conf
ADDRESS_CONF=$CURR_DIR/address.conf
BLACKLIST_IP_CONF=$CURR_DIR/blacklist-ip.conf
CUSTOM_CONF=$CURR_DIR/custom.conf
DOMAIN_BLOCK_LIST=$CURR_DIR/domain-block.list
DOMAIN_FORWARDING_LIST=$CURR_DIR/domain-forwarding.list
SMARTDNS_UI_LIB=$SMARTDNS_DIR/plugin/smartdns-ui/libsmartdns_ui.so
SMARTDNS_DHCP_LIB=$SMARTDNS_DIR/plugin/dhcp_server/dhcp_server.so
SMARTDNS_Z_LIB=$SMARTDNS_DIR/libz.so.1
SMARTDNS_OPENSSL_DIR=$SMARTDNS_DIR/openssl
SMARTDNS_WEBUI_DIR=$SMARTDNS_DIR/smartdns-webui/out

showhelp()
{
	echo "Usage: make [OPTION]"
	echo "Options:"
	echo " -o               output directory."
	echo " --arch           archtecture."
	echo " --ver            version."
	echo " -h               show this message."
}

build()
{
	ROOT=/tmp/smartdns-openwrt
	rm -fr $ROOT

	mkdir -p $ROOT
	cp $CURR_DIR/* $ROOT/ -af
	cd $ROOT/
	mkdir $ROOT/root/usr/sbin -p
	mkdir $ROOT/root/etc/init.d -p
	mkdir $ROOT/root/etc/smartdns -p
	mkdir $ROOT/root/etc/smartdns/domain-set -p 
	mkdir $ROOT/root/etc/smartdns/ip-set -p 
	mkdir $ROOT/root/etc/smartdns/conf.d -p 
	mkdir $ROOT/root/etc/smartdns/download -p 
	mkdir $ROOT/root/etc/smartdns/data -p
	mkdir $ROOT/root/usr/lib/smartdns -p
	mkdir $ROOT/root/usr/share/smartdns/wwwroot -p

	cp $SMARTDNS_CONF  $ROOT/root/etc/smartdns/
	cp $ADDRESS_CONF $ROOT/root/etc/smartdns/
	cp $BLACKLIST_IP_CONF $ROOT/root/etc/smartdns/
	cp $CUSTOM_CONF $ROOT/root/etc/smartdns/
	cp $DOMAIN_BLOCK_LIST $ROOT/root/etc/smartdns/
	cp $DOMAIN_FORWARDING_LIST $ROOT/root/etc/smartdns/
	cp $CURR_DIR/files/etc $ROOT/root/ -af
	cp $SMARTDNS_UI_LIB $ROOT/root/usr/lib/smartdns_ui.so
	cp $SMARTDNS_DHCP_LIB $ROOT/root/usr/lib/dhcp_server.so || true
	cp $SMARTDNS_Z_LIB $ROOT/root/usr/lib/smartdns/libz.so.1
	cp $SMARTDNS_OPENSSL_DIR/libcrypto.so.3 $ROOT/root/usr/lib/smartdns/
	cp $SMARTDNS_OPENSSL_DIR/libssl.so.3 $ROOT/root/usr/lib/smartdns/
	cp -r $SMARTDNS_WEBUI_DIR/* $ROOT/root/usr/share/smartdns/wwwroot/
	cp $SMARTDNS_BIN $ROOT/root/usr/sbin
	if [ $? -ne 0 ]; then
		echo "copy smartdns file failed."
		rm -fr $ROOT/
		return 1
	fi

	chmod +x $ROOT/root/etc/init.d/smartdns
	INST_SIZE="`du -sb $ROOT/root/ | awk '{print $1}'`"

	sed -i "s/^Architecture.*/Architecture: $ARCH/g" $ROOT/control/control
	sed -i "s/Version:.*/Version: $VER/" $ROOT/control/control
	sed -i "s/^\(bind .*\):53/\1:6053/g" $ROOT/root/etc/smartdns/smartdns.conf
	if [ ! -z "$INST_SIZE" ]; then
		echo "Installed-Size: $INST_SIZE" >> $ROOT/control/control
	fi

	sed -i -e "s/, *libopenssl *,* */,/g" -e "s/^Depends: *,/Depends:/" -e "s/, *$//" $ROOT/control/control

	cd $ROOT/control
	chmod +x *
	tar zcf ../control.tar.gz --owner=0 --group=0 ./
	cd $ROOT

	tar zcf $ROOT/data.tar.gz -C root --owner=0 --group=0 .
	tar zcf $OUTPUTDIR/smartdns_with_ui.$VER.$FILEARCH.ipk --owner=0 --group=0 ./control.tar.gz ./data.tar.gz ./debian-binary
	tar zcf $OUTPUTDIR/smartdns_with_ui.$VER.$FILEARCH.tar.gz  --owner=0 --group=0 $ROOT/root/usr

	which apk >/dev/null 2>&1
	if [ $? -eq 0 ]; then
		APK_VER=$(echo $VER | sed -e 's/\.v//' -e 's/\.\([^.]*\)$/-r\1/')
		ARCH="`echo $ARCH | sed 's/all/noarch/g'`"
		apk mkpkg \
			--info "name:smartdns" \
			--info "version:$APK_VER" \
			--info "description:A smartdns Server" \
			--info "arch:$ARCH" \
			--info "license:GPL" \
			--info "origin: https://github.com/pymumu/smartdns.git" \
			--info "depends:libc libpthread" \
			--script "post-install:$ROOT/control/postinst" \
			--script "pre-deinstall:$ROOT/control/prerm" \
			--files "$ROOT/root/" \
			--output "$OUTPUTDIR/smartdns_with_ui.$VER.$FILEARCH.apk"
		if [ $? -ne 0 ]; then
			echo "build apk package failed."
			rm -fr $ROOT/
			return 1
		fi
	else
		echo "== warning: apk tool not found, skip build apk package. =="
	fi

	rm -fr $ROOT/
}

main()
{
	OPTS=`getopt -o o:h --long arch:,ver:,filearch: \
		-n  "" -- "$@"`

	if [ $? != 0 ] ; then echo "Terminating..." >&2 ; exit 1 ; fi

	# Note the quotes around `$TEMP': they are essential!
	eval set -- "$OPTS"

	while true; do
		case "$1" in
		--arch)
			ARCH="$2"
			shift 2;;
		--filearch)
			FILEARCH="$2"
			shift 2;;
		--ver)
			VER="$2"
			shift 2;;
		-o )
			OUTPUTDIR="$2"
			shift 2;;
		-h | --help )
			showhelp
			return 0
			shift ;;
		-- ) shift; break ;;
		* ) break ;;
		esac
	done

	if [ -z "$ARCH" ]; then
		echo "please input arch."
		return 1;
	fi

	if [ -z "$FILEARCH" ]; then
		FILEARCH=$ARCH
	fi

	if [ -z "$OUTPUTDIR" ]; then
		OUTPUTDIR=$CURR_DIR;
	fi

	build
}

main $@
exit $?


