<?php
/** F02-X24-021: FIDO trust metadata must fail closed on ambiguous provider values. */
declare(strict_types=1);
define('ABSPATH',__DIR__.'/');
$GLOBALS['fido_result']=null;$GLOBALS['fido_calls']=0;
function sanitize_key($value){return preg_replace('/[^a-z0-9_-]/','',strtolower((string)$value));}
function apply_filters($hook,$default,...$args){
 if($hook!=='sauth_fido_metadata_lookup_v1'){return $default;}
 ++$GLOBALS['fido_calls'];
 if($GLOBALS['fido_result'] instanceof Throwable){throw $GLOBALS['fido_result'];}
 return $GLOBALS['fido_result'];
}
function fido_need($condition,$message){if(!$condition){fwrite(STDERR,"RED: ".$message.PHP_EOL);exit(1);}}
require __DIR__.'/../../includes/class-sauth-fido-trust.php';
$aaguid='00112233445566778899aabbccddeeff';
$none=SAUTH_FIDO_Trust::assess($aaguid,'none');
fido_need(($none['status']??'')==='privacy_preserving'&&($none['hardware_backed']??null)===false&&$GLOBALS['fido_calls']===0,'none attestation must not claim hardware or query metadata');
$GLOBALS['fido_result']=['verified'=>'false','status'=>'fido_certified_l1','trust_level'=>'hardware','hardware_backed'=>true];
$falseString=SAUTH_FIDO_Trust::assess($aaguid,'packed');
fido_need(($falseString['status']??'')==='unavailable'&&($falseString['hardware_backed']??null)===false,'truthy string false provider verification accepted');
$GLOBALS['fido_result']=['verified'=>1,'status'=>'fido_certified_l1','trust_level'=>'hardware','hardware_backed'=>true];
$integer=SAUTH_FIDO_Trust::assess($aaguid,'packed');
fido_need(($integer['status']??'')==='unavailable'&&($integer['hardware_backed']??null)===false,'integer provider verification accepted');
$GLOBALS['fido_result']=new RuntimeException('synthetic FIDO metadata provider outage');
$exception=SAUTH_FIDO_Trust::assess($aaguid,'packed');
fido_need(($exception['status']??'')==='unavailable'&&($exception['hardware_backed']??null)===false,'metadata provider exception escaped or trusted');
$GLOBALS['fido_result']=['verified'=>true,'status'=>'fido_certified_l1','trust_level'=>'hardware','hardware_backed'=>'false','revoked'=>false];
$hardwareString=SAUTH_FIDO_Trust::assess($aaguid,'packed');
fido_need(($hardwareString['hardware_backed']??null)===false,'truthy string false hardware claim accepted');
fido_need(($hardwareString['trust_level']??'')==='unverified','hardware trust level survived without a strict hardware-backed proof');
$GLOBALS['fido_result']=['verified'=>true,'status'=>'revoked','trust_level'=>'hardware','hardware_backed'=>true,'revoked'=>false];
$revoked=SAUTH_FIDO_Trust::assess($aaguid,'packed');
fido_need(($revoked['status']??'')==='revoked'&&($revoked['trust_level']??'')==='blocked'&&($revoked['hardware_backed']??null)===false,'revoked authenticator trusted');
$GLOBALS['fido_result']=['verified'=>true,'status'=>'fido_certified_l1','trust_level'=>'hardware','hardware_backed'=>true,'revoked'=>false];
$valid=SAUTH_FIDO_Trust::assess($aaguid,'packed');
fido_need(($valid['hardware_backed']??null)===true&&($valid['status']??'')==='fido_certified_l1','explicit verified metadata result rejected');
echo "PASS FIDO strict provider verification, exception containment, revocation and boolean hardware trust (mock).".PHP_EOL;
