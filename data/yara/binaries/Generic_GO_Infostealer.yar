rule Generic_GO_Infostealer
{
meta:
	description = "Identifies generic infostealers written in GO."
	author = "@bartblaze"
	date = "2026-12"
	tlp = "CLEAR"

strings:
	$go = "Go build ID:"
	
	$cmd_GetHWID = "main.GetHWID"
	$cmd_GetHWID2 = "main.GetHWID2"
	$cmd_Steal = "main.Steal"
	$cmd_Suicide = "main.Suicide"
	$cmd_c2Server = "main.c2Server"
	$cmd_executeCommand = "main.executeCommand"
	$cmd_getActiveWin = "main.getActiveWin"
	$cmd_getChromeAutofils = "main.getChromeAutofils"
	$cmd_getChromeCookies = "main.getChromeCookies"
	$cmd_getChromeLogins = "main.getChromeLogins"
	$cmd_getChromeToken = "main.getChromeToken"
	$cmd_getClipboardText = "main.getClipboardText"
	$cmd_getDevices = "main.getDevices"
	$cmd_getDiscord = "main.getDiscord"
	$cmd_getDrives = "main.getDrives"
	$cmd_getGeckoCookies = "main.getGeckoCookies"
	$cmd_getGeckoLogins = "main.getGeckoLogins"
	$cmd_getMics = "main.getMics"
	$cmd_getScreen = "main.getScreen"
	$cmd_getSteams = "main.getSteams"
	$cmd_getWebcams = "main.getWebcams"
	$cmd_keyPressCallback = "main.keyPressCallback"
	$cmd_klog = "main.klog"
	$cmd_runKeylogger = "main.runKeylogger"
	$cmd_screenStream = "main.screenStream"
	$cmd_selfDelete = "main.selfDelete"
	$cmd_sendScreen = "main.sendScreen"
	$cmd_shellCommand = "main.shellCommand"
	$cmd_startKeylogger = "main.startKeylogger"
	$cmd_stopKeylogger = "main.stopKeylogger"

condition:
	uint16(0) == 0x5A4D and $go and 15 of ($cmd_*)
}
