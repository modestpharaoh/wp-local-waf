<?php
/**
 * Complete ISO 3166-1 alpha-2 country registry for WP-Local-WAF.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class WPLW_Countries {

	public static function all(): array {
		return array(
			'AF' => array( 'Afghanistan', 'AS' ), 'AL' => array( 'Albania', 'EU' ), 'DZ' => array( 'Algeria', 'AF' ),
			'AD' => array( 'Andorra', 'EU' ), 'AO' => array( 'Angola', 'AF' ), 'AR' => array( 'Argentina', 'SA' ),
			'AM' => array( 'Armenia', 'AS' ), 'AU' => array( 'Australia', 'OC' ), 'AT' => array( 'Austria', 'EU' ),
			'AZ' => array( 'Azerbaijan', 'AS' ), 'BS' => array( 'Bahamas', 'NA' ), 'BH' => array( 'Bahrain', 'AS' ),
			'BD' => array( 'Bangladesh', 'AS' ), 'BY' => array( 'Belarus', 'EU' ), 'BE' => array( 'Belgium', 'EU' ),
			'BZ' => array( 'Belize', 'NA' ), 'BJ' => array( 'Benin', 'AF' ), 'BT' => array( 'Bhutan', 'AS' ),
			'BO' => array( 'Bolivia', 'SA' ), 'BA' => array( 'Bosnia and Herzegovina', 'EU' ), 'BW' => array( 'Botswana', 'AF' ),
			'BR' => array( 'Brazil', 'SA' ), 'BN' => array( 'Brunei', 'AS' ), 'BG' => array( 'Bulgaria', 'EU' ),
			'BF' => array( 'Burkina Faso', 'AF' ), 'BI' => array( 'Burundi', 'AF' ), 'KH' => array( 'Cambodia', 'AS' ),
			'CM' => array( 'Cameroon', 'AF' ), 'CA' => array( 'Canada', 'NA' ), 'CV' => array( 'Cape Verde', 'AF' ),
			'CF' => array( 'Central African Republic', 'AF' ), 'TD' => array( 'Chad', 'AF' ), 'CL' => array( 'Chile', 'SA' ),
			'CN' => array( 'China', 'AS' ), 'CO' => array( 'Colombia', 'SA' ), 'CG' => array( 'Congo', 'AF' ),
			'CD' => array( 'DR Congo', 'AF' ), 'CR' => array( 'Costa Rica', 'NA' ), 'CI' => array( "Cote d'Ivoire", 'AF' ),
			'HR' => array( 'Croatia', 'EU' ), 'CU' => array( 'Cuba', 'NA' ), 'CY' => array( 'Cyprus', 'EU' ),
			'CZ' => array( 'Czechia', 'EU' ), 'DK' => array( 'Denmark', 'EU' ), 'DJ' => array( 'Djibouti', 'AF' ),
			'DO' => array( 'Dominican Republic', 'NA' ), 'EC' => array( 'Ecuador', 'SA' ), 'EG' => array( 'Egypt', 'AF' ),
			'SV' => array( 'El Salvador', 'NA' ), 'EE' => array( 'Estonia', 'EU' ), 'ET' => array( 'Ethiopia', 'AF' ),
			'FJ' => array( 'Fiji', 'OC' ), 'FI' => array( 'Finland', 'EU' ), 'FR' => array( 'France', 'EU' ),
			'GA' => array( 'Gabon', 'AF' ), 'GM' => array( 'Gambia', 'AF' ), 'GE' => array( 'Georgia', 'AS' ),
			'DE' => array( 'Germany', 'EU' ), 'GH' => array( 'Ghana', 'AF' ), 'GR' => array( 'Greece', 'EU' ),
			'GT' => array( 'Guatemala', 'NA' ), 'GN' => array( 'Guinea', 'AF' ), 'GY' => array( 'Guyana', 'SA' ),
			'HT' => array( 'Haiti', 'NA' ), 'HN' => array( 'Honduras', 'NA' ), 'HK' => array( 'Hong Kong', 'AS' ),
			'HU' => array( 'Hungary', 'EU' ), 'IS' => array( 'Iceland', 'EU' ), 'IN' => array( 'India', 'AS' ),
			'ID' => array( 'Indonesia', 'AS' ), 'IR' => array( 'Iran', 'AS' ), 'IQ' => array( 'Iraq', 'AS' ),
			'IE' => array( 'Ireland', 'EU' ), 'IL' => array( 'Israel', 'AS' ), 'IT' => array( 'Italy', 'EU' ),
			'JM' => array( 'Jamaica', 'NA' ), 'JP' => array( 'Japan', 'AS' ), 'JO' => array( 'Jordan', 'AS' ),
			'KZ' => array( 'Kazakhstan', 'AS' ), 'KE' => array( 'Kenya', 'AF' ), 'KP' => array( 'North Korea', 'AS' ),
			'KR' => array( 'South Korea', 'AS' ), 'KW' => array( 'Kuwait', 'AS' ), 'KG' => array( 'Kyrgyzstan', 'AS' ),
			'LA' => array( 'Laos', 'AS' ), 'LV' => array( 'Latvia', 'EU' ), 'LB' => array( 'Lebanon', 'AS' ),
			'LY' => array( 'Libya', 'AF' ), 'LI' => array( 'Liechtenstein', 'EU' ), 'LT' => array( 'Lithuania', 'EU' ),
			'LU' => array( 'Luxembourg', 'EU' ), 'MO' => array( 'Macao', 'AS' ), 'MG' => array( 'Madagascar', 'AF' ),
			'MW' => array( 'Malawi', 'AF' ), 'MY' => array( 'Malaysia', 'AS' ), 'MV' => array( 'Maldives', 'AS' ),
			'ML' => array( 'Mali', 'AF' ), 'MT' => array( 'Malta', 'EU' ), 'MR' => array( 'Mauritania', 'AF' ),
			'MU' => array( 'Mauritius', 'AF' ), 'MX' => array( 'Mexico', 'NA' ), 'MD' => array( 'Moldova', 'EU' ),
			'MC' => array( 'Monaco', 'EU' ), 'MN' => array( 'Mongolia', 'AS' ), 'ME' => array( 'Montenegro', 'EU' ),
			'MA' => array( 'Morocco', 'AF' ), 'MZ' => array( 'Mozambique', 'AF' ), 'MM' => array( 'Myanmar', 'AS' ),
			'NA' => array( 'Namibia', 'AF' ), 'NP' => array( 'Nepal', 'AS' ), 'NL' => array( 'Netherlands', 'EU' ),
			'NZ' => array( 'New Zealand', 'OC' ), 'NI' => array( 'Nicaragua', 'NA' ), 'NE' => array( 'Niger', 'AF' ),
			'NG' => array( 'Nigeria', 'AF' ), 'MK' => array( 'North Macedonia', 'EU' ), 'NO' => array( 'Norway', 'EU' ),
			'OM' => array( 'Oman', 'AS' ), 'PK' => array( 'Pakistan', 'AS' ), 'PS' => array( 'Palestine', 'AS' ),
			'PA' => array( 'Panama', 'NA' ), 'PG' => array( 'Papua New Guinea', 'OC' ), 'PY' => array( 'Paraguay', 'SA' ),
			'PE' => array( 'Peru', 'SA' ), 'PH' => array( 'Philippines', 'AS' ), 'PL' => array( 'Poland', 'EU' ),
			'PT' => array( 'Portugal', 'EU' ), 'PR' => array( 'Puerto Rico', 'NA' ), 'QA' => array( 'Qatar', 'AS' ),
			'RO' => array( 'Romania', 'EU' ), 'RU' => array( 'Russia', 'EU' ), 'RW' => array( 'Rwanda', 'AF' ),
			'SA' => array( 'Saudi Arabia', 'AS' ), 'SN' => array( 'Senegal', 'AF' ), 'RS' => array( 'Serbia', 'EU' ),
			'SG' => array( 'Singapore', 'AS' ), 'SK' => array( 'Slovakia', 'EU' ), 'SI' => array( 'Slovenia', 'EU' ),
			'SO' => array( 'Somalia', 'AF' ), 'ZA' => array( 'South Africa', 'AF' ), 'ES' => array( 'Spain', 'EU' ),
			'LK' => array( 'Sri Lanka', 'AS' ), 'SD' => array( 'Sudan', 'AF' ), 'SE' => array( 'Sweden', 'EU' ),
			'CH' => array( 'Switzerland', 'EU' ), 'SY' => array( 'Syria', 'AS' ), 'TW' => array( 'Taiwan', 'AS' ),
			'TJ' => array( 'Tajikistan', 'AS' ), 'TZ' => array( 'Tanzania', 'AF' ), 'TH' => array( 'Thailand', 'AS' ),
			'TN' => array( 'Tunisia', 'AF' ), 'TR' => array( 'Turkey', 'AS' ), 'TM' => array( 'Turkmenistan', 'AS' ),
			'UG' => array( 'Uganda', 'AF' ), 'UA' => array( 'Ukraine', 'EU' ), 'AE' => array( 'United Arab Emirates', 'AS' ),
			'GB' => array( 'United Kingdom', 'EU' ), 'US' => array( 'United States', 'NA' ), 'UY' => array( 'Uruguay', 'SA' ),
			'UZ' => array( 'Uzbekistan', 'AS' ), 'VE' => array( 'Venezuela', 'SA' ), 'VN' => array( 'Vietnam', 'AS' ),
			'YE' => array( 'Yemen', 'AS' ), 'ZM' => array( 'Zambia', 'AF' ), 'ZW' => array( 'Zimbabwe', 'AF' ),
		);
	}

	public static function flag( string $cc ): string {
		$cc = strtoupper( trim( $cc ) );
		if ( 2 !== strlen( $cc ) ) {
			return '🌐';
		}
		if ( function_exists( 'mb_chr' ) ) {
			return mb_chr( 127397 + ord( $cc[0] ), 'UTF-8' ) . mb_chr( 127397 + ord( $cc[1] ), 'UTF-8' );
		}
		return $cc;
	}
}
