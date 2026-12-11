#!/bin/sh
set -eu
cd "$(dirname "$0")"

# Select a compatible JDK for this process even if the shell defaults to an older Java.
java_compatible() {
  LAB_DETECTED_JAVA_VERSION="$("$1" -XshowSettings:properties -version 2>&1 | awk '/java.specification.version =/{print $3}')"
  case "$LAB_DETECTED_JAVA_VERSION" in ''|*[!0-9]*) return 1 ;; esac
  [ "$LAB_DETECTED_JAVA_VERSION" -ge 25 ]
}
if [ -z "${JAVA_BIN:-}" ] && ! java_compatible "${JAVA_HOME:+$JAVA_HOME/bin/}java"; then
  if [ -x /usr/libexec/java_home ] && /usr/libexec/java_home -v 25 >/dev/null 2>&1; then
    JAVA_HOME="$(/usr/libexec/java_home -v 25)"
    export JAVA_HOME
  elif [ -d "../../toolchain/jdk25/Contents/Home" ]; then
    JAVA_HOME="$(cd ../../toolchain/jdk25/Contents/Home && pwd)"
    export JAVA_HOME
  fi
fi
JAVA_BIN="${JAVA_BIN:-${JAVA_HOME:+$JAVA_HOME/bin/}java}"
export JAVA_BIN
LAB_JAVA_VERSION="$("$JAVA_BIN" -XshowSettings:properties -version 2>&1 | awk '/java.specification.version =/{print $3}')"
case "$LAB_JAVA_VERSION" in
  ''|*[!0-9]*) printf '%s\n' 'Java 25+ is required. Set JAVA_HOME to a JDK 25+ installation.' >&2; exit 1 ;;
esac
if [ "$LAB_JAVA_VERSION" -lt 25 ]; then
  printf '%s\n' 'Java 25+ is required. Set JAVA_HOME to a JDK 25+ installation.' >&2
  exit 1
fi
# Gradle and the independent consumer must use the selected Java installation.
# This also handles an explicit JAVA_BIN with an older JAVA_HOME in the shell.
LAB_JAVA_HOME="$("$JAVA_BIN" -XshowSettings:properties -version 2>&1 | sed -n 's/^[[:space:]]*java.home = //p')"
if [ ! -x "$LAB_JAVA_HOME/bin/javac" ]; then
  printf '%s\n' 'A full JDK is required to build the Spring consumer. Set JAVA_HOME to JDK 25.' >&2
  exit 1
fi
export JAVA_HOME="$LAB_JAVA_HOME"
export JAVA_BIN="$JAVA_HOME/bin/java"
./spring-consumer/gradlew -p spring-consumer --console=plain --no-daemon bootJar >&2
exec ./run.sh "$@"
