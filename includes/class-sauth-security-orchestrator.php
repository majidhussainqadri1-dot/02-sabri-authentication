<?php

defined( 'ABSPATH' ) || exit;

/**
 * Account-security orchestration for modern File 02 controls.
 * File 00 remains the canonical identity/membership authority.
 */
final class SAUTH_Security_Orchestrator {
	const ASSURANCE_V2_VERSION = '2.0.0';
	const TIMELINE_RETENTION   = 180 * DAY_IN_SECONDS;
	const RECOVERY_DEFAULT     = DAY_IN_SECONDS;
	const RECOVERY_MIN         = HOUR_IN_SECONDS;
	const RECOVERY_MAX         = 7 * DAY_IN_SECONDS;
	const LOCKDOWN_META        = '_sauth_emergency_lockdown_v1';
	const COMPROMISE_META      = '_sauth_compromise_watch_v1';

	public static function init() {
		add_shortcode( 'sabri_auth_security_center', array( __CLASS__, 'render_security_center' ) );
		add_shortcode( 'sabri_auth_collision_resolution', array( __CLASS__, 'render_collision_resolution' ) );
		add_action( 'wp_ajax_sauth_security_not_me', array( __CLASS__, 'not_me_ajax' ) );
		add_action( 'wp_ajax_sauth_security_lockdown', array( __CLASS__, 'lockdown_ajax' ) );
		add_action( 'wp_ajax_sauth_recovery_change_request', array( __CLASS__, 'recovery_change_ajax' ) );
		add_action( 'wp_ajax_sauth_recovery_change_cancel', array( __CLASS__, 'recovery_cancel_ajax' ) );
		add_action( 'admin_post_nopriv_sauth_resolve_collision', array( __CLASS__, 'resolve_collision_post' ) );
		add_action( 'admin_post_sauth_resolve_collision', array( __CLASS__, 'resolve_collision_post' ) );
		add_filter( 'sauth_authentication_assurance_v2', array( __CLASS__, 'assurance_filter' ), 20, 2 );
		add_filter( 'sauth/session_assurance', array( __CLASS__, 'file24_assurance_projection' ), 30, 4 );
		add_action( 'sauth_event_recorded', array( __CLASS__, 'observe_auth_event' ), 30, 1 );
		add_action( 'sauth_security_cleanup', array( __CLASS__, 'cleanup' ) );
		if ( function_exists( 'wp_next_scheduled' ) && ! wp_next_scheduled( 'sauth_security_cleanup' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'sauth_security_cleanup' );
		}
	}

	public static function observe_auth_event( $event ) {
		if ( ! is_array( $event ) ) { return; }
		$user_id = absint( $event['subject_user_id'] ?? 0 );
		$name = (string) ( $event['event_name'] ?? '' );
		if ( ! $user_id || '' === $name ) { return; }
		$map = array(
			'AccountAuthenticationSucceeded.v1' => array( 'authentication_succeeded','low' ),
			'AccountAuthenticationFailed.v1'    => array( 'authentication_failed','medium' ),
			'EmailVerified.v1'                  => array( 'email_verified','low' ),
			'PasswordResetCompleted.v1'         => array( 'password_reset_completed','high' ),
			'AuthSessionRevoked.v1'             => array( 'session_revoked','medium' ),
			'GoogleAccountLinked.v1'            => array( 'google_linked','medium' ),
			'GoogleAccountUnlinked.v1'          => array( 'google_unlinked','high' ),
			'PasskeyRegistered.v1'              => array( 'passkey_registered','medium' ),
			'PasskeyAuthenticated.v1'           => array( 'passkey_authenticated','low' ),
			'PasskeyRevoked.v1'                 => array( 'passkey_revoked','high' ),
		);
		if ( ! isset( $map[ $name ] ) ) { return; }
		$payload = isset( $event['payload'] ) && is_array( $event['payload'] ) ? $event['payload'] : array();
		$safe = array();
		foreach ( array( 'method','reason','risk','risk_score','step_up','completion_required' ) as $key ) {
			if ( isset( $payload[ $key ] ) ) { $safe[ $key ] = $payload[ $key ]; }
		}
		self::timeline_event( $user_id, $map[ $name ][0], $map[ $name ][1], $safe );
	}

	public static function timeline_event( $user_id, $event_type, $severity='low', array $details=array() ) {
		global $wpdb;
		$user_id = absint( $user_id );
		$event_type = sanitize_key( (string) $event_type );
		$severity = in_array( $severity, array( 'low','medium','high','critical' ), true ) ? $severity : 'low';
		if ( ! $user_id || '' === $event_type ) { return false; }
		$safe = array();
		// Detail VALUES, not only detail KEYS, are an exfiltration boundary.
		// Only strictly coded, bounded diagnostic fields may be persisted;
		// email, IP, URLs, bearer text, free-form PII and arbitrary payloads
		// must not survive a security event emitted by another module.
		$allowed_keys = array( 'method','reason','kind','risk','risk_score','step_up','completion_required','source_event','apply_after','source' );
		foreach ( array_slice( $details, 0, 20, true ) as $k=>$v ) {
			$k = sanitize_key( (string) $k );
			if ( ! in_array( $k, $allowed_keys, true ) || ! is_scalar( $v ) ) { continue; }
			if ( 'source_event' === $k ) {
				$value = strtolower( trim( (string) $v ) );
				if ( preg_match( '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D', $value ) ) { $safe[$k] = $value; }
			} elseif ( 'risk_score' === $k || 'apply_after' === $k ) {
				$value = (string) $v;
				if ( preg_match( '/^(?:0|[1-9][0-9]{0,10})$/D', $value ) && ( 'apply_after' === $k || (int) $value <= 100 ) ) { $safe[$k] = (int) $value; }
			} elseif ( 'step_up' === $k || 'completion_required' === $k ) {
				if ( is_bool( $v ) || 0 === $v || 1 === $v ) { $safe[$k] = (bool) $v; }
			} else {
				$value = strtolower( trim( (string) $v ) );
				if ( preg_match( '/^[a-z][a-z0-9_]{0,63}$/D', $value ) && ! preg_match( '/(?:bearer|secret|token|api_key|private_key)/i', $value ) ) { $safe[$k] = $value; }
			}
		}
		$public_id = strtolower( wp_generate_uuid4() );
		$stored = $wpdb->insert(
			SAUTH_Activator::table( 'security_timeline' ),
			array(
				'public_id'=>$public_id,'user_id'=>$user_id,'event_type'=>$event_type,'severity'=>$severity,
				'device_hash'=>SA_Security::client_fingerprint(),'details_json'=>wp_json_encode($safe),
				'created_at'=>current_time('mysql',true),
			),
			array('%s','%d','%s','%s','%s','%s','%s')
		);
		return 1 === (int) $stored ? $public_id : false;
	}

	public static function timeline( $user_id, $limit=50 ) {
		global $wpdb;
		$limit = max( 1, min( 100, absint( $limit ) ) );
		$rows = $wpdb->get_results( $wpdb->prepare( 'SELECT public_id,event_type,severity,details_json,created_at FROM ' . SAUTH_Activator::table('security_timeline') . ' WHERE user_id=%d ORDER BY id DESC LIMIT %d', absint($user_id), $limit ), ARRAY_A );
		if ( ! is_array($rows) || '' !== (string) $wpdb->last_error ) {
			return new WP_Error( 'sauth_timeline_unavailable', 'Account-security activity cannot be verified at the moment.' );
		}
		foreach ( $rows as &$row ) { $row['details'] = json_decode((string)$row['details_json'],true); unset($row['details_json']); }
		unset($row);
		return $rows;
	}

	public static function authentication_blocked( $user_id ) {
		$user_id = absint($user_id);
		if ( ! $user_id ) { return false; }
		// The generation-release boundary requires a sole, unambiguous row.
		// Never let the first of conflicting rows hide an active lockdown.
		$states = get_user_meta( $user_id, self::LOCKDOWN_META, false );
		if ( ! is_array($states) || count($states) > 1 ) { return true; }
		if ( array() === $states ) { return false; }
		$state = reset($states);
		if ( ! is_array( $state ) ) { return true; }
		if ( true === ( $state['active'] ?? null ) ) { return true; }
		if ( false !== ( $state['active'] ?? null ) ) { return true; }
		// Only the exact generation-bearing release postcondition can clear a
		// lockdown. A legacy/malformed inactive-looking row is not proof.
		$generation = $state['generation'] ?? null;
		$released_at = $state['released_at'] ?? null;
		if ( ! is_string( $generation )
			|| ! preg_match( '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D', $generation )
			|| ! is_int( $released_at ) || $released_at <= 0 || $released_at > time() ) {
			return true;
		}
		return false;
	}

	public static function compromise_watch( $user_id ) {
		$state = get_user_meta( absint($user_id), self::COMPROMISE_META, true );
		return is_array($state) && absint($state['expires_at'] ?? 0) > time();
	}

	public static function emergency_lockdown( $user_id, $reason='user_request' ) {
		$user_id=absint($user_id);
		if(!$user_id){return false;}
		$state=array('active'=>true,'reason'=>sanitize_key($reason),'started_at'=>time(),'generation'=>strtolower(wp_generate_uuid4()));
		update_user_meta($user_id,self::LOCKDOWN_META,$state);
		update_user_meta($user_id,self::COMPROMISE_META,array('started_at'=>time(),'expires_at'=>time()+7*DAY_IN_SECONDS,'reason'=>sanitize_key($reason)));
		// Read-back is authoritative: update_user_meta() may also return false
		// when an identical value was already present. Never claim success
		// unless the persisted lockdown and compromise watch are effective.
		$lockdown_persisted = $state === get_user_meta($user_id,self::LOCKDOWN_META,true);
		$watch_persisted = self::compromise_watch($user_id);
		$sessions = SAUTH_Session_Manager::revoke_user_sessions($user_id,'emergency_lockdown');
		$assurance_invalidated = !class_exists('SAUTH_Passkey_Runtime') || true === SAUTH_Passkey_Runtime::invalidate_user_assurance($user_id);
		if(class_exists('SAUTH_Shared_Signals')){SAUTH_Shared_Signals::emit('risc','credential_compromise',$user_id,array('reason'=>'user_lockdown'));}
		self::timeline_event($user_id,'emergency_lockdown','critical',array('reason'=>sanitize_key($reason)));
		SA_Membership_Adapter::audit('authentication_emergency_lockdown',$user_id,array('reason'=>sanitize_key($reason)));
		return $lockdown_persisted && $watch_persisted && true === $sessions && $assurance_invalidated;
	}

	/** Atomically replace only the exact File02-owned state that was authorized.
	 * No unconditional delete or missing-row upsert: if the generation changed,
	 * was erased, or is ambiguous, do not release it. Invalidate WP meta cache
	 * after the bounded write and verify the sole persisted state.
	 */
	private static function release_lockdown_generation( $user_id, array $expected ) {
		global $wpdb;
		if ( true !== ( $expected['active'] ?? null ) || ! isset( $wpdb->usermeta ) ) { return false; }
		wp_cache_delete( $user_id, 'user_meta' );
		if ( array($expected) !== get_user_meta( $user_id, self::LOCKDOWN_META, false ) ) { return false; }
		$released = array( 'active'=>false, 'generation'=>(string)($expected['generation'] ?? ''), 'released_at'=>time() );
		$changed = $wpdb->query( $wpdb->prepare(
			"UPDATE {$wpdb->usermeta} SET meta_value=%s WHERE user_id=%d AND meta_key=%s AND BINARY meta_value=BINARY %s LIMIT 1",
			maybe_serialize($released), $user_id, self::LOCKDOWN_META, maybe_serialize($expected)
		) );
		wp_cache_delete( $user_id, 'user_meta' );
		return 1 === $changed && '' === (string)$wpdb->last_error && array($released) === get_user_meta( $user_id, self::LOCKDOWN_META, false );
	}

	public static function clear_lockdown( $user_id ) {
		if ( ! is_int($user_id) || $user_id <= 0 ) { return false; }
		$state = get_user_meta($user_id,self::LOCKDOWN_META,true);
		if(!is_array($state) || true !== ($state['active'] ?? null) || !self::smart_step_up($user_id,'lockdown_release')){return false;}
		if ( ! self::release_lockdown_generation($user_id,$state) ) { return false; }
		self::timeline_event($user_id,'emergency_lockdown_released','high');
		return !self::authentication_blocked($user_id);
	}

	public static function clear_lockdown_by_canonical_recovery( $user_id, array $evidence=array() ) {
		if ( ! is_int($user_id) || $user_id <= 0 || (class_exists('SAUTH_Operations') && SAUTH_Operations::safe_mode()) ) { return false; }
		$state = get_user_meta($user_id,self::LOCKDOWN_META,true);
		if ( ! is_array($state) || true !== ($state['active'] ?? null) ) { return false; }
		$generation = $state['generation'] ?? null;
		// Legacy lockdowns without a generation require supervised re-issuance,
		// never interpret an unbound historical approval as authority.
		if ( ! is_string($generation) || ! preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D',$generation) ) { return false; }
		$context = array('contract_version'=>'1.0.0','lockdown_generation'=>$generation);
		try {
			$authorized = true === apply_filters( 'sauth_lockdown_recovery_authorize_v1', false, $user_id, $evidence, $context );
		} catch ( Throwable $error ) {
			// The independent owner outcome is unknown. Leave containment intact.
			return false;
		}
		if ( ! $authorized || ! self::release_lockdown_generation($user_id,$state) ) { return false; }
		self::timeline_event( $user_id, 'emergency_lockdown_released', 'critical', array( 'method'=>'canonical_privileged_recovery' ) );
		SA_Membership_Adapter::audit( 'authentication_emergency_lockdown_recovered', $user_id );
		return ! self::authentication_blocked( $user_id );
	}

	public static function report_not_me( $user_id, $timeline_id ) {
		global $wpdb;
		$user_id=absint($user_id); $timeline_id=sanitize_text_field((string)$timeline_id);
		$owned=$wpdb->get_var($wpdb->prepare('SELECT public_id FROM '.SAUTH_Activator::table('security_timeline').' WHERE public_id=%s AND user_id=%d',$timeline_id,$user_id));
		if(!$owned){return new WP_Error('sauth_timeline_event_not_found','Security event not found.');}
		update_user_meta($user_id,self::COMPROMISE_META,array('started_at'=>time(),'expires_at'=>time()+7*DAY_IN_SECONDS,'reason'=>'unrecognized_event'));
		if ( ! self::compromise_watch( $user_id ) ) {
			// A failed user-meta write may otherwise return false success while
			// future login risk sees no active compromise watch.
			self::emergency_lockdown( $user_id, 'unrecognized_event_watch_unverified' );
			return new WP_Error( 'sauth_not_me_compromise_watch_unverified', 'The security watch could not be durably verified; additional account containment was attempted.' );
		}
		$revoked = SAUTH_Session_Manager::revoke_other_sessions($user_id,(string)wp_get_session_token(),'unrecognized_security_event');
		if ( true !== $revoked ) {
			// Never acknowledge containment when WordPress/File 02 revocation
			// postconditions failed. Attempt user-scoped emergency lockdown.
			self::emergency_lockdown($user_id,'unrecognized_event_containment_failed');
			return new WP_Error('sauth_not_me_containment_unverified','Session containment could not be verified. Account security has been escalated.');
		}
		if ( ! class_exists('SAUTH_Shared_Signals') ) {
			self::emergency_lockdown($user_id,'unrecognized_event_signal_unavailable');
			return new WP_Error('sauth_not_me_signal_unverified','A verified security signal could not be recorded.');
		}
		$signal = SAUTH_Shared_Signals::emit('risc','credential_compromise',$user_id,array('reason'=>'unrecognized_event'));
		if ( is_wp_error( $signal ) || ! is_string( $signal ) || '' === $signal ) {
			self::emergency_lockdown($user_id,'unrecognized_event_signal_failed');
			return new WP_Error('sauth_not_me_signal_unverified','A verified security signal could not be recorded.');
		}
		self::timeline_event($user_id,'unrecognized_event_reported','high',array('source_event'=>$timeline_id));
		return true;
	}

	public static function risk_v2( $user_id ) {
		global $wpdb;
		$user_id=absint($user_id); if(!$user_id){return array('score'=>100,'reasons'=>array('subject_invalid'));}
		$score=0;$reasons=array();
		if(self::compromise_watch($user_id)){$score+=45;$reasons[]='compromise_watch';}
		$table=SAUTH_Activator::table('auth_devices');
		$devices=$wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$table} WHERE user_id=%d AND last_seen_at>=%s",$user_id,gmdate('Y-m-d H:i:s',time()-HOUR_IN_SECONDS)));
		$devices_unavailable=null===$devices || ''!==(string)$wpdb->last_error;
		$networks=$wpdb->get_var($wpdb->prepare("SELECT COUNT(DISTINCT network_hash) FROM {$table} WHERE user_id=%d AND last_seen_at>=%s",$user_id,gmdate('Y-m-d H:i:s',time()-HOUR_IN_SECONDS)));
		$networks_unavailable=null===$networks || ''!==(string)$wpdb->last_error;
		if($devices_unavailable || $networks_unavailable){
			$score=100;$reasons[]='device_risk_unavailable';
		} else {
			if((int)$devices>=4){$score+=20;$reasons[]='rapid_device_velocity';}
			if((int)$networks>=3){$score+=20;$reasons[]='rapid_network_velocity';}
		}
		if(class_exists('SAUTH_Shared_Signals')){
			$shared=SAUTH_Shared_Signals::risk_score_for_user($user_id);
			if(is_wp_error($shared)){
				// Authentication must not assume zero risk when security evidence is unavailable.
				$score=100; $reasons[]='shared_security_unavailable';
			} elseif(is_int($shared) && $shared>0){
				$score+=$shared;$reasons[]='shared_security_signal';
			}
		}
		$reasons = array_values( array_unique( $reasons ) );
		return array('score'=>min(100,$score),'reasons'=>$reasons,'explanations'=>self::explain_reasons($reasons));
	}

	public static function explain_reasons( array $reasons ) {
		$map=array(
			'compromise_watch'=>'Recent account-security concern',
			'rapid_device_velocity'=>'Several devices were seen in a short period',
			'rapid_network_velocity'=>'Several network contexts were seen in a short period',
			'shared_security_signal'=>'A verified security signal raised risk',
			'shared_security_unavailable'=>'Security signal evidence could not be verified',
			'device_risk_unavailable'=>'Device and network risk evidence could not be verified',
			'new_device'=>'This device is new',
			'new_network'=>'This network context is new',
			'recent_failures'=>'Several recent sign-in attempts failed',
		);
		$out=array(); foreach($reasons as $r){$r=sanitize_key((string)$r);if(isset($map[$r])){$out[]=$map[$r];}}
		return $out;
	}

	public static function assurance_v2( $user_id ) {
		$user_id=absint($user_id);
		if(!$user_id || get_current_user_id()!==$user_id || self::authentication_blocked($user_id)){return array('result'=>'deny','contract_version'=>self::ASSURANCE_V2_VERSION);}
		$base=class_exists('SAUTH_Passkey_Runtime')?SAUTH_Passkey_Runtime::current_assurance($user_id):array();
		$method=(string)($base['method']??'');
		$verified=absint($base['verified_at']??0);
		if('webauthn_passkey'!==$method || empty($base['passkey_asserted']) || !$verified || $verified<time()-300){return array('result'=>'deny','contract_version'=>self::ASSURANCE_V2_VERSION);}
		$risk=self::risk_v2($user_id);
		return array(
			'result'=>'allow','contract'=>'sauth.authentication-assurance','contract_version'=>self::ASSURANCE_V2_VERSION,
			'owner'=>'file02','method'=>$method,'freshness_seconds'=>max(0,time()-$verified),
			'risk_score'=>absint($risk['score']),'user_verification'=>true,'phishing_resistant'=>true,
			'hardware_backed'=>!empty($base['hardware_backed']),'verified_at'=>$verified,'expires_at'=>min($verified+300,time()+300),
			'session_binding'=>hash_hmac('sha256',(string)wp_get_session_token(),wp_salt('auth')),
			'fingerprint_binding'=>SA_Security::client_fingerprint(),
		);
	}


	public static function assurance_filter( $baseline, $user_id ) {
		$receipt = self::assurance_v2( absint( $user_id ) );
		return 'allow' === ( $receipt['result'] ?? '' ) ? $receipt : ( is_array( $baseline ) ? $baseline : array() );
	}

	/**
	 * File 24's actual read-only authentication-assurance consumer currently
	 * uses sauth/session_assurance. Translate only native File 02 evidence.
	 *
	 * No File 00 membership role is granted here. A current WP session alone
	 * does not establish fresh MFA, risk clearance or privileged authorization.
	 * Every decision remains current-user, session, time and purpose bound.
	 */
	public static function file24_assurance_projection( $baseline, $user_id, $purpose, $context = array() ) {
		$projection = is_array( $baseline ) ? $baseline : array();
		$user_id = absint( $user_id );
		$projection['authenticated'] = false;
		$projection['recent_authentication'] = false;
		$projection['mfa_satisfied'] = false;
		$projection['session_risk'] = 'unknown';
		$projection['assurance_ref'] = '';
		if ( ! $user_id || get_current_user_id() !== $user_id || self::authentication_blocked( $user_id ) ) {
			return $projection;
		}
		$projection['authenticated'] = true; // Exact current WordPress subject only.
		$receipt = self::assurance_v2( $user_id );
		if ( 'allow' !== ( $receipt['result'] ?? '' ) ) { return $projection; }
		$score = isset( $receipt['risk_score'] ) && is_int( $receipt['risk_score'] ) ? max( 0, min( 100, $receipt['risk_score'] ) ) : 100;
		$projection['session_risk'] = $score >= 80 ? 'high' : ( $score >= 40 ? 'medium' : 'low' );
		$fresh = !empty( $receipt['user_verification'] )
			&& !empty( $receipt['phishing_resistant'] )
			&& absint( $receipt['verified_at'] ?? 0 ) > time() - 300
			&& absint( $receipt['expires_at'] ?? 0 ) > time();
		if ( ! $fresh || $score >= 80 ) { return $projection; }
		$projection['recent_authentication'] = true;
		$projection['mfa_satisfied'] = true;
		$purpose = sanitize_key( (string) $purpose );
		$evidence = $user_id . '|' . $purpose . '|' . (string) $receipt['verified_at'] . '|' .
			(string) ( $receipt['session_binding'] ?? '' ) . '|' . (string) ( $receipt['fingerprint_binding'] ?? '' );
		$projection['assurance_ref'] = 'sauth:' . hash_hmac( 'sha256', $evidence, wp_salt( 'auth' ) );
		return $projection;
	}

	public static function smart_step_up( $user_id, $action, array $policy=array() ) {
		$receipt=self::assurance_v2($user_id);
		if('allow'!==($receipt['result']??'')){return false;}
		// Privileged actions cannot use a valid passkey to bypass a failed
		// security-evidence source or a high-risk compromise assessment.
		$risk_score = isset($receipt['risk_score']) ? absint($receipt['risk_score']) : 100;
		$max_risk = isset($policy['max_risk']) ? max(0,min(79,absint($policy['max_risk']))) : 79;
		if($risk_score>$max_risk){return false;}
		$minimum=isset($policy['max_age'])?max(30,min(300,absint($policy['max_age']))):300;
		if(absint($receipt['freshness_seconds']??9999)>$minimum){return false;}
		if(!empty($policy['phishing_resistant']) && empty($receipt['phishing_resistant'])){return false;}
		return true === apply_filters('sauth_smart_step_up_allow_v1',true,absint($user_id),sanitize_key((string)$action),$receipt,$policy);
	}

	public static function allow_method_removal( $user_id, $method ) {
		$user_id=absint($user_id);$method=sanitize_key((string)$method);
		if(!$user_id || !self::smart_step_up($user_id,'remove_'.$method,array('phishing_resistant'=>true,'max_age'=>300))){return false;}
		return true;
	}


	/**
	 * Create an opaque one-time collision case. The submitted identifier remains
	 * encrypted inside File 02 and the public route receives only random values.
	 */
	public static function create_collision_case( $identifier, $reason='possible_existing_account' ) {
		global $wpdb;
		if ( class_exists( 'SAUTH_Operations' ) && SAUTH_Operations::safe_mode() ) {
			return new WP_Error( 'sauth_safe_mode_active', 'High-risk account resolution is paused by Safe Mode.' );
		}
		$identifier = trim( strtolower( (string) $identifier ) );
		if ( '' === $identifier || strlen( $identifier ) > 320 ) { return new WP_Error( 'sauth_collision_identifier_invalid', 'Account resolution could not be started.' ); }
		$public_id = strtolower( wp_generate_uuid4() );
		$token = SA_Security::random_token( 32 );
		$token_cipher = SA_Security::encrypt( $token );
		$payload_cipher = SA_Security::encrypt( wp_json_encode( array( 'identifier'=>$identifier, 'reason'=>sanitize_key( $reason ) ) ) );
		if ( '' === $token || '' === $token_cipher || '' === $payload_cipher ) { return new WP_Error( 'sauth_collision_protection_failed', 'Account resolution could not be protected.' ); }
		$now = current_time( 'mysql', true );
		$stored = $wpdb->insert(
			SAUTH_Activator::table( 'recovery_changes' ),
			array(
				'public_id'=>$public_id, 'user_id'=>0, 'change_kind'=>'collision_resolution',
				'payload_ciphertext'=>$payload_cipher, 'owner_token_ciphertext'=>$token_cipher,
				'fingerprint_hash'=>SA_Security::client_fingerprint(), 'status'=>'pending',
				'apply_after'=>$now, 'created_at'=>$now, 'updated_at'=>$now,
			),
			array( '%s','%d','%s','%s','%s','%s','%s','%s','%s','%s' )
		);
		if ( 1 !== (int) $stored ) { return new WP_Error( 'sauth_collision_store_failed', 'Account resolution could not be started.' ); }
		// Short-lived, fingerprint-bound server handoff: bearer proof never enters a navigable URL.
		$handoff_key = 'sauth_collision_' . hash_hmac( 'sha256', $public_id . '|' . SA_Security::client_fingerprint(), wp_salt( 'auth' ) );
		if ( ! set_transient( $handoff_key, $token, 10 * MINUTE_IN_SECONDS ) ) {
			// Do not strand a pending collision case without its one-time proof.
			$deleted = $wpdb->delete( SAUTH_Activator::table( 'recovery_changes' ), array( 'public_id'=>$public_id, 'status'=>'pending' ), array( '%s','%s' ) );
			if ( 1 !== (int) $deleted ) {
				// If compensation cannot delete, make the case ineligible for resolution.
				// A failed UPDATE is still an operational reconciliation incident; never return a proof.
				$cancelled = $wpdb->update( SAUTH_Activator::table( 'recovery_changes' ), array( 'status'=>'cancelled', 'updated_at'=>$now ), array( 'public_id'=>$public_id, 'status'=>'pending' ), array( '%s','%s' ), array( '%s','%s' ) );
				if ( 1 !== (int) $cancelled ) {
					// Both database compensations failed. No bearer proof is returned;
					// surface a distinct incident for durable operational reconciliation.
					return new WP_Error( 'sauth_collision_reconciliation_required', 'Account resolution could not be completed; manual reconciliation is required.' );
				}
			}
			return new WP_Error( 'sauth_collision_handoff_failed', 'Account resolution could not be protected.' );
		}
		return array(
			'case'=>$public_id,
			'proof'=>$token,
			'url'=>add_query_arg( array( 'case'=>$public_id ), home_url( '/resolve-account/' ) ),
		);
	}

	private static function existing_email_collision_subject( array $payload, array $context, $commit ) {
		if ( 'email_collision' !== ($payload['reason'] ?? null)
			|| ! class_exists('SAUTH_Account_Contract') || ! is_callable(array('SAUTH_Account_Contract','existing_email_collision'))
			|| ! function_exists('get_current_user_id') ) { return 0; }
		$user_id = get_current_user_id();
		if ( ! is_int($user_id) || $user_id <= 0 || ! self::smart_step_up($user_id,'existing_email_collision',array('phishing_resistant'=>true,'max_age'=>300)) ) { return 0; }
		$decision = SAUTH_Account_Contract::existing_email_collision($payload,$context,$commit);
		return is_array($decision) && 'allow' === ($decision['result'] ?? null)
			&& 'same_account_no_merge' === ($decision['scope'] ?? null)
			&& $user_id === ($decision['user_id'] ?? null) ? $user_id : 0;
	}

	public static function resolve_collision_case( $public_id, $owner_token ) {
		global $wpdb;
		if ( class_exists( 'SAUTH_Operations' ) && SAUTH_Operations::safe_mode() ) {
			return new WP_Error( 'sauth_safe_mode_active', 'High-risk account resolution is paused by Safe Mode.' );
		}
		if ( ! self::valid_recovery_reference($public_id) || ! self::valid_recovery_proof($owner_token) ) {
			return new WP_Error( 'sauth_collision_case_invalid', 'Account-resolution case is invalid.' );
		}
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM " . SAUTH_Activator::table( 'recovery_changes' ) . " WHERE public_id=%s AND change_kind='collision_resolution'", $public_id ), ARRAY_A );
		if ( ! is_array( $row ) || 'pending' !== (string) ( $row['status'] ?? '' ) ) { return new WP_Error( 'sauth_collision_case_unavailable', 'Account-resolution case is unavailable.' ); }
		// The transient protects browser handoff; enforce the same lifetime at the
		// server-side claim boundary even if a caller retained the original proof.
		$created_at = strtotime( (string) ( $row['created_at'] ?? '' ) . ' UTC' );
		if ( false === $created_at || $created_at > time() || time() - $created_at >= 600 ) {
			return new WP_Error( 'sauth_collision_case_expired', 'Account-resolution case has expired.' );
		}
		if ( ! hash_equals( (string) ( $row['fingerprint_hash'] ?? '' ), SA_Security::client_fingerprint() ) ) {
			return new WP_Error( 'sauth_collision_fingerprint_mismatch', 'Account-resolution context changed.' );
		}
		$expected = SA_Security::decrypt( (string) $row['owner_token_ciphertext'] );
		if ( ! self::valid_recovery_proof($expected) || ! hash_equals( $expected, $owner_token ) ) { return new WP_Error( 'sauth_collision_proof_invalid', 'Account-resolution proof is invalid.' ); }
		$payload_json = SA_Security::decrypt( (string) $row['payload_ciphertext'] );
		$payload = json_decode( (string) $payload_json, true );
		if ( ! is_array( $payload ) ) { return new WP_Error( 'sauth_collision_payload_invalid', 'Account-resolution case is unreadable.' ); }
		// A missing canonical owner has performed no side effects. Keep the case
		// pending and usable if a verified File 00 adapter becomes available.
		// A registered owner that fails AFTER claim remains processing, because
		// its side effects cannot be safely inferred or replayed here.
		// An authenticated human may resolve only the SAME already verified
		// email account through the narrow File00 native decision. No sign-in,
		// merge, contact change or lost-factor recovery is granted here.
		$self_context = array( 'contract_version'=>'1.0.0', 'case'=>$public_id, 'fingerprint'=>SA_Security::client_fingerprint() );
		$self_subject = self::existing_email_collision_subject($payload,$self_context,false);
		$legacy_owner = false !== has_filter( 'sauth_resolve_collision_case_v1' );
		if ( ! $self_subject && ! $legacy_owner ) {
			return new WP_Error( 'sauth_collision_owner_unavailable', 'Account-resolution verification is temporarily unavailable.' );
		}
		/* File 00/canonical identity owner must make the final decision. File 02
		 * never performs an email-only merge. */
		// Claim before invoking a side-effect-capable canonical owner. A failed owner
		// decision remains in processing for manual reconciliation: never replay it.
		$claim = $wpdb->update(
			SAUTH_Activator::table( 'recovery_changes' ),
			array( 'status'=>'processing', 'updated_at'=>current_time( 'mysql', true ) ),
			array( 'public_id'=>$public_id, 'status'=>'pending' ),
			array( '%s','%s' ), array( '%s','%s' )
		);
		if ( 1 !== (int) $claim ) { return new WP_Error( 'sauth_collision_state_race', 'Account-resolution state changed.' ); }
		try {
			if ( $self_subject ) {
				$confirmed = self::existing_email_collision_subject($payload,$self_context,true);
				$result = $confirmed === $self_subject ? array('result'=>'allow','user_id'=>$confirmed) : null;
			} else {
				$result = apply_filters( 'sauth_resolve_collision_case_v1', null, $payload, array( 'case'=>$public_id, 'fingerprint'=>SA_Security::client_fingerprint() ) );
			}
		} catch ( Throwable $error ) {
			// A claimed operation cannot be retried on an unknown owner outcome.
			return new WP_Error('sauth_collision_reconciliation_required','Account-resolution owner outcome is uncertain; supervised reconciliation is required before further action.');
		}
		if ( ! is_array( $result ) || 'allow' !== ( $result['result'] ?? null ) || ! is_int( $result['user_id'] ?? null ) || $result['user_id'] <= 0 ) {
			return new WP_Error( 'sauth_collision_owner_verification_required', 'Canonical identity verification is required before an account can be resolved.' );
		}
		$changed = $wpdb->update(
			SAUTH_Activator::table( 'recovery_changes' ),
			array( 'user_id'=>absint( $result['user_id'] ), 'status'=>'applied', 'updated_at'=>current_time( 'mysql', true ) ),
			array( 'public_id'=>$public_id, 'status'=>'processing' ),
			array( '%d','%s','%s' ), array( '%s','%s' )
		);
		if ( 1 !== (int) $changed ) {
			// Canonical File00 owner MAY already have approved/mutated identity.
			// Processing is intentionally retained: never advertise retry or replay.
			return new WP_Error( 'sauth_collision_reconciliation_required', 'Account-resolution owner outcome is uncertain; supervised reconciliation is required before further action.' );
		}
		self::timeline_event( absint( $result['user_id'] ), 'account_collision_resolved', 'high', array( 'method'=>'canonical_owner_verification' ) );
		return array( 'result'=>'allow', 'user_id'=>absint( $result['user_id'] ) );
	}

	public static function resolve_collision_post() {
		check_admin_referer( 'sauth_resolve_collision', 'sauth_nonce' );
		if ( class_exists( 'SAUTH_Operations' ) && SAUTH_Operations::safe_mode() ) {
			// Never consume a legitimate handoff proof during an incident freeze.
			wp_safe_redirect( home_url( '/resolve-account/?status=temporarily_unavailable' ) );
			exit;
		}
		$case = isset( $_POST['case'] ) ? sanitize_text_field( wp_unslash( $_POST['case'] ) ) : '';
		$proof = isset( $_POST['proof'] ) ? (string) wp_unslash( $_POST['proof'] ) : '';
		$handoff_key = 'sauth_collision_' . hash_hmac( 'sha256', $case . '|' . SA_Security::client_fingerprint(), wp_salt( 'auth' ) );
		$result = self::resolve_collision_case( $case, $proof );
		$proof = ''; unset( $_POST['proof'] );
		if ( is_wp_error( $result ) && 'sauth_collision_owner_unavailable' === $result->get_error_code() ) {
			// The owner has not acted: keep the short-lived proof only server-side.
			wp_safe_redirect( add_query_arg( array( 'case'=>$case, 'status'=>'temporarily_unavailable' ), home_url( '/resolve-account/' ) ) );
			exit;
		}
		delete_transient( $handoff_key );
		if ( is_wp_error( $result ) ) {
			wp_safe_redirect( add_query_arg( 'status', 'verification_required', home_url( '/resolve-account/' ) ) );
			exit;
		}
		wp_safe_redirect( SA_Membership_Adapter::login_url( home_url( '/' ) ) );
		exit;
	}

	public static function schedule_recovery_change( $user_id, $kind, array $payload, $delay=self::RECOVERY_DEFAULT ) {
		global $wpdb;
		if ( class_exists( 'SAUTH_Operations' ) && SAUTH_Operations::safe_mode() ) {
			return new WP_Error( 'sauth_safe_mode_active', 'High-risk account resolution is paused by Safe Mode.' );
		}
		$user_id=absint($user_id);$kind=sanitize_key((string)$kind);
		/* Collision resolution has a separate 600-second, fingerprint-bound owner flow.
		 * Never mint a collision case through generic 1h–7d recovery scheduling. */
		$allowed=array('email_change','phone_change','provider_unlink','passkey_remove','recovery_contact');
		if(!$user_id || !in_array($kind,$allowed,true) || !self::smart_step_up($user_id,'recovery_change_'.$kind)){return new WP_Error('sauth_recovery_step_up_required','Fresh strong authentication is required.');}
		$delay=max(self::RECOVERY_MIN,min(self::RECOVERY_MAX,absint($delay)));
		$token=SA_Security::random_token(32);$cipher=SA_Security::encrypt($token);$payload_cipher=SA_Security::encrypt(wp_json_encode($payload));
		if(''===$token||''===$cipher||''===$payload_cipher){return new WP_Error('sauth_recovery_token_failed','Recovery change could not be protected.');}
		$public_id=strtolower(wp_generate_uuid4());$now=time();
		$stored=$wpdb->insert(SAUTH_Activator::table('recovery_changes'),array(
			'public_id'=>$public_id,'user_id'=>$user_id,'change_kind'=>$kind,'payload_ciphertext'=>$payload_cipher,
			'owner_token_ciphertext'=>$cipher,'fingerprint_hash'=>SA_Security::client_fingerprint(),'status'=>'pending',
			'apply_after'=>gmdate('Y-m-d H:i:s',$now+$delay),'created_at'=>gmdate('Y-m-d H:i:s',$now),'updated_at'=>gmdate('Y-m-d H:i:s',$now)
		),array('%s','%d','%s','%s','%s','%s','%s','%s','%s','%s'));
		if(1!==(int)$stored){return new WP_Error('sauth_recovery_store_failed','Recovery change could not be stored.');}
		self::timeline_event($user_id,'recovery_change_pending','high',array('kind'=>$kind,'apply_after'=>$now+$delay));
		return array('public_id'=>$public_id,'owner_token'=>$token,'apply_after'=>$now+$delay);
	}

	private static function valid_recovery_reference( $value ) {
		return is_string($value) && 1 === preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D',$value);
	}
	private static function valid_recovery_proof( $value ) {
		return is_string($value) && '' !== $value && strlen($value) <= 512;
	}

	public static function cancel_recovery_change( $user_id, $public_id, $owner_token ) {
		global $wpdb;
		if ( ! is_int($user_id) || $user_id <= 0 || ! self::valid_recovery_reference($public_id) || ! self::valid_recovery_proof($owner_token) ) { return false; }
		$row=$wpdb->get_row($wpdb->prepare('SELECT * FROM '.SAUTH_Activator::table('recovery_changes').' WHERE public_id=%s AND user_id=%d',$public_id,absint($user_id)),ARRAY_A);
		if(!is_array($row)||'pending'!==(string)$row['status']){return false;}
		$expected=SA_Security::decrypt((string)$row['owner_token_ciphertext']);
		if(!self::valid_recovery_proof($expected)||!hash_equals($expected,$owner_token)){return false;}
		$updated=$wpdb->update(SAUTH_Activator::table('recovery_changes'),array('status'=>'cancelled','updated_at'=>current_time('mysql',true)),array('public_id'=>$public_id,'user_id'=>absint($user_id),'status'=>'pending'),array('%s','%s'),array('%s','%d','%s'));
		return 1===(int)$updated;
	}

	public static function apply_recovery_change( $public_id, $owner_token ) {
		global $wpdb;
		if ( class_exists( 'SAUTH_Operations' ) && SAUTH_Operations::safe_mode() ) {
			return new WP_Error( 'sauth_safe_mode_active', 'High-risk account resolution is paused by Safe Mode.' );
		}
		if ( ! self::valid_recovery_reference($public_id) ) { return new WP_Error('sauth_recovery_reference_invalid','Canonical recovery reference is invalid.'); }
		if ( ! self::valid_recovery_proof($owner_token) ) { return new WP_Error('sauth_recovery_token_invalid','Recovery change token is invalid.'); }
		$row=$wpdb->get_row($wpdb->prepare('SELECT * FROM '.SAUTH_Activator::table('recovery_changes').' WHERE public_id=%s',$public_id),ARRAY_A);
		if(!is_array($row)||'pending'!==(string)$row['status']){return new WP_Error('sauth_recovery_not_ready','Recovery change is not ready.');}
		// Database stores UTC. An unreadable/invalid cooling-off date must
		// NOT be coerced to false (epoch 0) and treated as already elapsed.
		$apply_after = $row['apply_after'] ?? null;
		if(!is_string($apply_after) || !preg_match('/^\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}$/D',$apply_after)){
			return new WP_Error('sauth_recovery_not_ready','Recovery cooling-off time is unverifiable.');
		}
		$scheduled = DateTimeImmutable::createFromFormat('!Y-m-d H:i:s',$apply_after,new DateTimeZone('UTC'));
		$calendar_errors = DateTimeImmutable::getLastErrors();
		if(!$scheduled || $scheduled->format('Y-m-d H:i:s')!==$apply_after || (is_array($calendar_errors) && ($calendar_errors['warning_count'] || $calendar_errors['error_count'])) || $scheduled->getTimestamp()>time()){
			return new WP_Error('sauth_recovery_not_ready','Recovery cooling-off time has not been verified as elapsed.');
		}
		$expected=SA_Security::decrypt((string)$row['owner_token_ciphertext']);
		if(!self::valid_recovery_proof($expected)||!hash_equals($expected,$owner_token)){return new WP_Error('sauth_recovery_token_invalid','Recovery change token is invalid.');}
		// Collision resolution has a dedicated short-lived, fingerprint-bound owner flow.
		// Never route collision cases through the generic recovery handler, which lacks
		// that flow's 600-second proof lifetime and owner-specific decision contract.
		if ( 'collision_resolution' === (string) $row['change_kind'] ) { return new WP_Error( 'sauth_collision_dedicated_flow_required', 'Use the protected account-resolution flow.' ); }
		// Do not send corrupted or unknown operation kinds or invalid subjects to the canonical owner.
		if ( ! is_string( $row['change_kind'] ?? null ) || ! in_array( $row['change_kind'], array( 'email_change','phone_change','provider_unlink','passkey_remove','recovery_contact' ), true ) || ( ! is_int( $row['user_id'] ?? null ) && ! is_string( $row['user_id'] ?? null ) ) || ! preg_match( '/^[1-9][0-9]*$/D', (string) $row['user_id'] ) || (string) (int) $row['user_id'] !== (string) $row['user_id'] ) {
			return new WP_Error( 'sauth_recovery_scope_invalid', 'Canonical recovery scope is invalid.' );
		}
		$payload_json=SA_Security::decrypt((string)$row['payload_ciphertext']);
		$payload=is_string($payload_json)?json_decode($payload_json,true):null;
		if(!is_array($payload)){return new WP_Error('sauth_recovery_payload_invalid','Recovery change payload is unreadable.');}
		// An absent canonical owner has performed no side effects: preserve pending.
		// Once invoked, uncertain owner effects remain processing; no replay.
		if ( false === has_filter( 'sauth_apply_recovery_change_v1' ) ) {
			return new WP_Error( 'sauth_recovery_owner_unavailable', 'Canonical recovery authorization is temporarily unavailable.' );
		}
		if ( ! is_string( $row['public_id'] ?? null ) || ! preg_match( '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D', $row['public_id'] ) || ! is_string( $public_id ) || ! hash_equals( $row['public_id'], $public_id ) ) {
			return new WP_Error( 'sauth_recovery_reference_invalid', 'Canonical recovery reference is invalid.' );
		}
		// Atomic one-time claim: a competing worker must never reach the owner.
		// Keep uncertain outcomes in processing for manual reconciliation.
		$claim=$wpdb->update(SAUTH_Activator::table('recovery_changes'),array('status'=>'processing','updated_at'=>current_time('mysql',true)),array('public_id'=>$public_id,'status'=>'pending'),array('%s','%s'),array('%s','%s'));
		if(1!==(int)$claim){return new WP_Error('sauth_recovery_state_race','Recovery change state changed.');}
		// The stable, opaque stored operation reference is necessary for owner-side
		// idempotency and supervised reconciliation. It is not identity evidence
		// or permission; the canonical owner must independently authorize it.
		$owner_context = array(
			'request_id' => (string) $row['public_id'],
			'contract_version' => '1.0.0',
		);
		try {
			$result=apply_filters('sauth_apply_recovery_change_v1',null,(string)$row['change_kind'],absint($row['user_id']),$payload,$owner_context);
		} catch ( Throwable $error ) {
			return new WP_Error('sauth_recovery_reconciliation_required','The canonical owner outcome is uncertain; manual reconciliation is required.');
		}
		if(true!==$result){return new WP_Error('sauth_recovery_handler_unavailable','Canonical owner did not approve or handle the recovery change.');}
		$updated=$wpdb->update(SAUTH_Activator::table('recovery_changes'),array('status'=>'applied','updated_at'=>current_time('mysql',true)),array('public_id'=>$public_id,'status'=>'processing'),array('%s','%s'),array('%s','%s'));
		if ( 1 !== (int)$updated ) {
			// Owner may already have mutated canonical identity state. Keep
			// processing for supervised reconciliation; never auto-replay.
			return new WP_Error('sauth_recovery_reconciliation_required','The canonical owner may have completed its action; manual reconciliation is required.');
		}
		return true;
	}

	public static function not_me_ajax() {
		if(!is_user_logged_in()){wp_send_json_error(array('code'=>'authentication_required'),401);} check_ajax_referer('sauth_security_center','nonce');
		$id=isset($_POST['event_id'])?sanitize_text_field(wp_unslash($_POST['event_id'])):'';
		$result=self::report_not_me(get_current_user_id(),$id);
		is_wp_error($result)?wp_send_json_error(array('code'=>$result->get_error_code()),400):wp_send_json_success(array('contained'=>true));
	}
	public static function lockdown_ajax() {
		if(!is_user_logged_in()){wp_send_json_error(array('code'=>'authentication_required'),401);} check_ajax_referer('sauth_security_center','nonce');
		$subject = get_current_user_id();
		if ( !self::emergency_lockdown($subject,'user_request') || !self::authentication_blocked($subject) ) {
			wp_send_json_error(array('code'=>'lockdown_unverified'),503);
		}
		wp_send_json_success(array('locked'=>true));
	}
	public static function recovery_change_ajax() { wp_send_json_error(array('code'=>'use_canonical_owner_flow'),409); }
	public static function recovery_cancel_ajax() { wp_send_json_error(array('code'=>'use_canonical_owner_flow'),409); }

	public static function render_security_center() {
		if(!is_user_logged_in()){return '<div class="sa-auth-shell"><p>'.esc_html__( 'Sign in to review account security.', 'sabri-authentication' ).'</p></div>';}
		$rows=self::timeline(get_current_user_id(),30);
		$timeline_unavailable = is_wp_error( $rows );
		if ( $timeline_unavailable ) { $rows = array(); }
		ob_start(); ?>
		<main class="sa-auth-shell" dir="<?php echo esc_attr( is_rtl() ? 'rtl' : 'ltr' ); ?>"><section class="sa-auth-card" aria-labelledby="sauth-security-title">
		<h1 id="sauth-security-title"><?php echo esc_html__( 'Account Security', 'sabri-authentication' ); ?></h1>
		<p><?php echo esc_html__( 'Review recent authentication activity. Exact IP addresses and secrets are not displayed.', 'sabri-authentication' ); ?></p>
		<button type="button" class="sa-secondary-button" data-sauth-lockdown><?php echo esc_html__( 'Secure My Account', 'sabri-authentication' ); ?></button>
		<?php if ( $timeline_unavailable ) : ?><p class="sa-notice sa-notice-error" role="alert"><?php echo esc_html__( 'Security activity cannot be verified at the moment.', 'sabri-authentication' ); ?></p><?php endif; ?>
		<ul class="sauth-security-timeline">
		<?php foreach($rows as $row): ?><li><strong><?php echo esc_html(ucwords(str_replace('_',' ',(string)$row['event_type']))); ?></strong> — <?php
			$auth_time_utc = strtotime( (string)$row['created_at'] . ' UTC' );
			$auth_time_format = (string)get_option('date_format','Y-m-d') . ' ' . (string)get_option('time_format','H:i');
			echo false === $auth_time_utc ? esc_html__( 'Time unavailable', 'sabri-authentication' ) : esc_html( wp_date( $auth_time_format, $auth_time_utc ) );
		?> <button type="button" data-sauth-not-me="<?php echo esc_attr((string)$row['public_id']); ?>"><?php echo esc_html__( 'This was not me', 'sabri-authentication' ); ?></button></li><?php endforeach; ?>
		</ul></section></main><?php return (string)ob_get_clean();
	}
	public static function render_collision_resolution(){
		$case = isset( $_GET['case'] ) ? sanitize_text_field( wp_unslash( $_GET['case'] ) ) : '';
		$proof = '';
		if ( preg_match( '/^[0-9a-f-]{36}$/', $case ) ) {
			$handoff_key = 'sauth_collision_' . hash_hmac( 'sha256', $case . '|' . SA_Security::client_fingerprint(), wp_salt( 'auth' ) );
			$proof = (string) get_transient( $handoff_key );
		}
		$status = isset( $_GET['status'] ) ? sanitize_key( wp_unslash( $_GET['status'] ) ) : '';
		ob_start(); ?>
		<section class="sa-auth-shell" dir="<?php echo esc_attr( is_rtl() ? 'rtl' : 'ltr' ); ?>"><div class="sa-auth-card"><h1><?php echo esc_html__( 'Resolve Existing Account', 'sabri-authentication' ); ?></h1>
		<p><?php echo esc_html__( 'Accounts are never merged silently or from email alone. This flow uses an opaque, one-time, fingerprint-bound case and requires verification by the canonical File 00 identity owner.', 'sabri-authentication' ); ?></p>
		<?php if ( 'verification_required' === $status ) : ?><div class="sa-notice sa-notice-error" role="status"><?php echo esc_html__( 'Additional canonical identity verification is required. No account was merged.', 'sabri-authentication' ); ?></div><?php endif; ?>
		<?php if ( 'temporarily_unavailable' === $status ) : ?><div class="sa-notice sa-notice-error" role="status"><?php echo esc_html__( 'Verification is temporarily unavailable. No account was merged; your protected proof retains only its original short lifetime.', 'sabri-authentication' ); ?></div><?php endif; ?>
		<?php if ( $case && $proof ) : ?><form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
		<input type="hidden" name="action" value="sauth_resolve_collision"><input type="hidden" name="case" value="<?php echo esc_attr( $case ); ?>"><input type="hidden" name="proof" value="<?php echo esc_attr( $proof ); ?>">
		<?php wp_nonce_field( 'sauth_resolve_collision', 'sauth_nonce' ); ?><button class="sa-primary-button" type="submit"><?php echo esc_html__( 'Verify and Continue Safely', 'sabri-authentication' ); ?></button></form>
		<?php else : ?><p><?php echo esc_html__( 'Start from the registration, sign-in, or account-recovery flow so a protected resolution case can be created without exposing whether an identifier exists.', 'sabri-authentication' ); ?></p><?php endif; ?>
		</div></section><?php return (string)ob_get_clean();
	}

	public static function cleanup() {
		global $wpdb;
		$table = SAUTH_Activator::table( 'recovery_changes' );
		$wpdb->query($wpdb->prepare('DELETE FROM '.SAUTH_Activator::table('security_timeline').' WHERE created_at<%s',gmdate('Y-m-d H:i:s',time()-self::TIMELINE_RETENTION)));
		/* A failed handoff or abandoned browser can leave a pending collision
		 * row whose one-time proof expires after 600 seconds. Expire those
		 * rows atomically; never change a processing owner claim or an
		 * unrelated 1h–7d recovery change. Retention purge follows later. */
		$wpdb->query( $wpdb->prepare(
			"UPDATE {$table} SET status='expired', updated_at=%s WHERE change_kind='collision_resolution' AND status='pending' AND created_at<=%s",
			current_time( 'mysql', true ),
			gmdate( 'Y-m-d H:i:s', time() - 600 )
		) );
		$wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE status IN ('applied','cancelled','expired') AND updated_at<%s",gmdate('Y-m-d H:i:s',time()-30*DAY_IN_SECONDS)));
	}
}
