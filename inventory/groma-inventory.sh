#!/bin/sh
# groma host inventory. Prints the OS release, running kernel, installed
# packages and the reboot-required flag. It only reads: it needs no root and
# no network, takes no input and writes no file. "groma inventory" sends
# exactly this text over SSH, where the account's login shell runs it, so
# that shell must be a POSIX shell (not csh or fish) unless this script is the
# forced command. To limit a key to it, install it root-owned,
# mode 0755, as the forced command in the audit account's authorized_keys:
#
#   from="<worker ip>",restrict,command="/usr/local/libexec/groma-inventory" ssh-ed25519 AAAA...
#
# On Debian and Ubuntu the output is the "limes-inventory 1" text format that
# limes accepts as an upload. Other systems list rpm or apk packages instead.
# Every section ends with its exit status, so cut-off output is detected.

PATH=/usr/sbin:/usr/bin:/sbin:/bin
LC_ALL=C
export PATH LC_ALL
exec </dev/null

section_begin() { printf '== begin %s\n' "$1"; }
section_end() { printf '\n== end %s %s\n' "$1" "$2"; }

printf '\nlimes-inventory 1\n'

section_begin os-release
cat /etc/os-release
section_end os-release $?

section_begin kernel
uname -r && uname -m
section_end kernel $?

if [ -s /var/lib/dpkg/status ]; then
  section_begin dpkg
  dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\n'
  section_end dpkg $?

  section_begin reboot
  if [ -e /var/run/reboot-required ]; then
    echo yes
    if [ -e /var/run/reboot-required.pkgs ]; then
      cat /var/run/reboot-required.pkgs
    fi
  else
    echo no
  fi
  section_end reboot $?
elif [ -e /var/lib/rpm/Packages ] || [ -e /var/lib/rpm/Packages.db ] || [ -e /var/lib/rpm/rpmdb.sqlite ] ||
  [ -e /usr/lib/sysimage/rpm/Packages ] || [ -e /usr/lib/sysimage/rpm/Packages.db ] || [ -e /usr/lib/sysimage/rpm/rpmdb.sqlite ]; then
  section_begin rpm
  rpm -qa --qf '%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{SOURCERPM}\t%{VENDOR}\n'
  section_end rpm $?

  # An rpm too old to know module labels rejects the tag.
  section_begin rpm-modules
  # If the tags cannot be listed, the section fails: that is not "unsupported".
  tags=$(rpm --querytags) &&
    if printf '%s\n' "$tags" | grep '^MODULARITYLABEL$' >/dev/null; then
      rpm -qa --qf '%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{MODULARITYLABEL}\n'
    else
      echo unsupported
    fi
  section_end rpm-modules $?
else
  # Only the name, version, architecture and origin lines: the rest of the
  # database is file lists.
  for db in /lib/apk/db/installed /usr/lib/apk/db/installed; do
    if [ -s "$db" ]; then
      section_begin apk
      grep -E '^([PVAo]:|$)' "$db"
      section_end apk $?
      break
    fi
  done
fi

printf '== done\n'
exit 0
