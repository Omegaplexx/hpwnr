#!/bin/sh
# Sourced by build.sh or sources.sh after their compiler/output arguments.
HPWNR_PRESET=full
HPWNR_PRESET_ID=0
case ${1-} in
	preset=*)
		HPWNR_PRESET=${1#preset=}; shift
		case $HPWNR_PRESET in
			full) HPWNR_PRESET_ID=0 ;;
			convert) HPWNR_PRESET_ID=1 ;;
			keys) HPWNR_PRESET_ID=2 ;;
			no-convert) HPWNR_PRESET_ID=3 ;;
			no-keys) HPWNR_PRESET_ID=4 ;;
			*) echo "error: unknown preset '$HPWNR_PRESET'" >&2; exit 2 ;;
		esac
		;;
esac
for HPWNR_OPTION in ${FLAGS-} "$@"; do
	case $HPWNR_OPTION in
		preset=*) echo "error: select only one preset, as the first option" >&2; exit 2 ;;
		-DHPWNR_*=*) HPWNR_OPTION_NAME=${HPWNR_OPTION%%=*} ;;
		-DHPWNR_*) HPWNR_OPTION_NAME=$HPWNR_OPTION ;;
		*) continue ;;
	esac
	case $HPWNR_OPTION_NAME in
		-DHPWNR_NO_NET|-DHPWNR_NO_BRIDGE|-DHPWNR_NO_URI|-DHPWNR_NO_SINGBOX|-DHPWNR_NO_MIHOMO|\
		-DHPWNR_NO_BASE64|-DHPWNR_NO_HAPP|-DHPWNR_NO_CRYPT1_4|-DHPWNR_NO_CRYPT5|\
		-DHPWNR_NO_V2RAYTUN|-DHPWNR_NO_INCY|-DHPWNR_NO_HELP|-DHPWNR_EXPORT|-DHPWNR_STATIC|-DHPWNR_JNI|\
		-DHPWNR_TESTING|-DHPWNR_TEST_WIN_PATHS|-DHPWNR_TEST_CONNECT_MS|-DHPWNR_TEST_READ_MS|\
		-DHPWNR_TEST_BRIDGE_HEAD_MS|-DHPWNR_TEST_BRIDGE_FETCH_MS) ;;
		*) echo "error: unsupported build switch '$HPWNR_OPTION'; select a preset or a supported module" >&2; exit 2 ;;
	esac
done
