<?php

defined( 'ABSPATH' ) || exit;

/** Adapter-ready FIDO authenticator trust metadata. */
final class SAUTH_FIDO_Trust {
	const CONTRACT_VERSION = '1.0.0';

	public static function assess( $aaguid, $attestation_format, array $context = array() ) {
		$aaguid = strtolower( preg_replace( '/[^0-9a-f]/i', '', (string) $aaguid ) );
		if ( 32 !== strlen( $aaguid ) ) {
			return array( 'status'=>'unknown','trust_level'=>'unverified','hardware_backed'=>false,'reason'=>'aaguid_invalid' );
		}
		/* attestation=none carries no verifiable device provenance. Never
		 * manufacture hardware-backed trust from an AAGUID alone. */
		if ( 'none' === strtolower( (string) $attestation_format ) ) {
			return array( 'status'=>'privacy_preserving','trust_level'=>'unverified','hardware_backed'=>false,'reason'=>'attestation_none' );
		}
		try {
			$metadata = apply_filters( 'sauth_fido_metadata_lookup_v1', null, $aaguid, $context );
		} catch ( Throwable $error ) {
			// Unknown metadata-provider outcomes must never establish authenticator trust.
			return array( 'status'=>'unavailable','trust_level'=>'unverified','hardware_backed'=>false,'reason'=>'metadata_provider_unavailable' );
		}
		if ( ! is_array( $metadata ) || true !== ( $metadata['verified'] ?? null ) ) {
			return array( 'status'=>'unavailable','trust_level'=>'unverified','hardware_backed'=>false,'reason'=>'metadata_unverified' );
		}
		$status = sanitize_key( (string) ( $metadata['status'] ?? 'unknown' ) );
		$level  = sanitize_key( (string) ( $metadata['trust_level'] ?? 'unverified' ) );
		$revoked = true === ( $metadata['revoked'] ?? null ) || in_array( $status, array( 'revoked','compromised','user_verification_bypass','attestation_key_compromise','user_key_remote_compromise','user_key_physical_compromise' ), true );
		$certified = in_array( $status, array( 'fido_certified','fido_certified_l1','fido_certified_l1plus','fido_certified_l2','fido_certified_l2plus','fido_certified_l3','fido_certified_l3plus' ), true );
		$hardware_backed = ! $revoked && $certified && true === ( $metadata['hardware_backed'] ?? null ) && in_array( $level, array( 'hardware','high' ), true );
		if ( ! in_array( $level, array( 'unverified','standard','high','hardware' ), true ) ) { $level = 'unverified'; }
		if ( ! $revoked && ! $certified ) { $level = 'unverified'; }
		if ( 'hardware' === $level && ! $hardware_backed ) { $level = 'unverified'; }
		return array(
			'status'          => $revoked ? 'revoked' : $status,
			'trust_level'     => $revoked ? 'blocked' : $level,
			'hardware_backed' => $hardware_backed,
			'reason'          => $revoked ? 'metadata_revoked' : 'metadata_verified',
		);
	}
}
