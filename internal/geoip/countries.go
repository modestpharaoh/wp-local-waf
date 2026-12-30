package geoip

import "strings"

// CountryInfo maps an ISO 3166-1 alpha-2 code to a deterministic numeric ID (1..255)
// used directly as the index inside the kernel eBPF geo_action_map array.
type CountryInfo struct {
	ID        uint16 `json:"id"`
	Code      string `json:"code"`
	Name      string `json:"name"`
	Continent string `json:"continent"`
}

var allCountries = []CountryInfo{
	{1, "AF", "Afghanistan", "AS"}, {2, "AL", "Albania", "EU"}, {3, "DZ", "Algeria", "AF"},
	{4, "AD", "Andorra", "EU"}, {5, "AO", "Angola", "AF"}, {6, "AG", "Antigua and Barbuda", "NA"},
	{7, "AR", "Argentina", "SA"}, {8, "AM", "Armenia", "AS"}, {9, "AU", "Australia", "OC"},
	{10, "AT", "Austria", "EU"}, {11, "AZ", "Azerbaijan", "AS"}, {12, "BS", "Bahamas", "NA"},
	{13, "BH", "Bahrain", "AS"}, {14, "BD", "Bangladesh", "AS"}, {15, "BB", "Barbados", "NA"},
	{16, "BY", "Belarus", "EU"}, {17, "BE", "Belgium", "EU"}, {18, "BZ", "Belize", "NA"},
	{19, "BJ", "Benin", "AF"}, {20, "BT", "Bhutan", "AS"}, {21, "BO", "Bolivia", "SA"},
	{22, "BA", "Bosnia and Herzegovina", "EU"}, {23, "BW", "Botswana", "AF"}, {24, "BR", "Brazil", "SA"},
	{25, "BN", "Brunei", "AS"}, {26, "BG", "Bulgaria", "EU"}, {27, "BF", "Burkina Faso", "AF"},
	{28, "BI", "Burundi", "AF"}, {29, "KH", "Cambodia", "AS"}, {30, "CM", "Cameroon", "AF"},
	{31, "CA", "Canada", "NA"}, {32, "CV", "Cape Verde", "AF"}, {33, "CF", "Central African Republic", "AF"},
	{34, "TD", "Chad", "AF"}, {35, "CL", "Chile", "SA"}, {36, "CN", "China", "AS"},
	{37, "CO", "Colombia", "SA"}, {38, "KM", "Comoros", "AF"}, {39, "CG", "Congo", "AF"},
	{40, "CD", "DR Congo", "AF"}, {41, "CR", "Costa Rica", "NA"}, {42, "CI", "Cote d'Ivoire", "AF"},
	{43, "HR", "Croatia", "EU"}, {44, "CU", "Cuba", "NA"}, {45, "CY", "Cyprus", "EU"},
	{46, "CZ", "Czechia", "EU"}, {47, "DK", "Denmark", "EU"}, {48, "DJ", "Djibouti", "AF"},
	{49, "DM", "Dominica", "NA"}, {50, "DO", "Dominican Republic", "NA"}, {51, "EC", "Ecuador", "SA"},
	{52, "EG", "Egypt", "AF"}, {53, "SV", "El Salvador", "NA"}, {54, "GQ", "Equatorial Guinea", "AF"},
	{55, "ER", "Eritrea", "AF"}, {56, "EE", "Estonia", "EU"}, {57, "SZ", "Eswatini", "AF"},
	{58, "ET", "Ethiopia", "AF"}, {59, "FJ", "Fiji", "OC"}, {60, "FI", "Finland", "EU"},
	{61, "FR", "France", "EU"}, {62, "GA", "Gabon", "AF"}, {63, "GM", "Gambia", "AF"},
	{64, "GE", "Georgia", "AS"}, {65, "DE", "Germany", "EU"}, {66, "GH", "Ghana", "AF"},
	{67, "GR", "Greece", "EU"}, {68, "GD", "Grenada", "NA"}, {69, "GT", "Guatemala", "NA"},
	{70, "GN", "Guinea", "AF"}, {71, "GW", "Guinea-Bissau", "AF"}, {72, "GY", "Guyana", "SA"},
	{73, "HT", "Haiti", "NA"}, {74, "HN", "Honduras", "NA"}, {75, "HK", "Hong Kong", "AS"},
	{76, "HU", "Hungary", "EU"}, {77, "IS", "Iceland", "EU"}, {78, "IN", "India", "AS"},
	{79, "ID", "Indonesia", "AS"}, {80, "IR", "Iran", "AS"}, {81, "IQ", "Iraq", "AS"},
	{82, "IE", "Ireland", "EU"}, {83, "IL", "Israel", "AS"}, {84, "IT", "Italy", "EU"},
	{85, "JM", "Jamaica", "NA"}, {86, "JP", "Japan", "AS"}, {87, "JO", "Jordan", "AS"},
	{88, "KZ", "Kazakhstan", "AS"}, {89, "KE", "Kenya", "AF"}, {90, "KI", "Kiribati", "OC"},
	{91, "KP", "North Korea", "AS"}, {92, "KR", "South Korea", "AS"}, {93, "KW", "Kuwait", "AS"},
	{94, "KG", "Kyrgyzstan", "AS"}, {95, "LA", "Laos", "AS"}, {96, "LV", "Latvia", "EU"},
	{97, "LB", "Lebanon", "AS"}, {98, "LS", "Lesotho", "AF"}, {99, "LR", "Liberia", "AF"},
	{100, "LY", "Libya", "AF"}, {101, "LI", "Liechtenstein", "EU"}, {102, "LT", "Lithuania", "EU"},
	{103, "LU", "Luxembourg", "EU"}, {104, "MO", "Macao", "AS"}, {105, "MG", "Madagascar", "AF"},
	{106, "MW", "Malawi", "AF"}, {107, "MY", "Malaysia", "AS"}, {108, "MV", "Maldives", "AS"},
	{109, "ML", "Mali", "AF"}, {110, "MT", "Malta", "EU"}, {111, "MH", "Marshall Islands", "OC"},
	{112, "MR", "Mauritania", "AF"}, {113, "MU", "Mauritius", "AF"}, {114, "MX", "Mexico", "NA"},
	{115, "FM", "Micronesia", "OC"}, {116, "MD", "Moldova", "EU"}, {117, "MC", "Monaco", "EU"},
	{118, "MN", "Mongolia", "AS"}, {119, "ME", "Montenegro", "EU"}, {120, "MA", "Morocco", "AF"},
	{121, "MZ", "Mozambique", "AF"}, {122, "MM", "Myanmar", "AS"}, {123, "NA", "Namibia", "AF"},
	{124, "NR", "Nauru", "OC"}, {125, "NP", "Nepal", "AS"}, {126, "NL", "Netherlands", "EU"},
	{127, "NZ", "New Zealand", "OC"}, {128, "NI", "Nicaragua", "NA"}, {129, "NE", "Niger", "AF"},
	{130, "NG", "Nigeria", "AF"}, {131, "MK", "North Macedonia", "EU"}, {132, "NO", "Norway", "EU"},
	{133, "OM", "Oman", "AS"}, {134, "PK", "Pakistan", "AS"}, {135, "PW", "Palau", "OC"},
	{136, "PS", "Palestine", "AS"}, {137, "PA", "Panama", "NA"}, {138, "PG", "Papua New Guinea", "OC"},
	{139, "PY", "Paraguay", "SA"}, {140, "PE", "Peru", "SA"}, {141, "PH", "Philippines", "AS"},
	{142, "PL", "Poland", "EU"}, {143, "PT", "Portugal", "EU"}, {144, "PR", "Puerto Rico", "NA"},
	{145, "QA", "Qatar", "AS"}, {146, "RO", "Romania", "EU"}, {147, "RU", "Russia", "EU"},
	{148, "RW", "Rwanda", "AF"}, {149, "KN", "Saint Kitts and Nevis", "NA"}, {150, "LC", "Saint Lucia", "NA"},
	{151, "VC", "Saint Vincent", "NA"}, {152, "WS", "Samoa", "OC"}, {153, "SM", "San Marino", "EU"},
	{154, "ST", "Sao Tome and Principe", "AF"}, {155, "SA", "Saudi Arabia", "AS"}, {156, "SN", "Senegal", "AF"},
	{157, "RS", "Serbia", "EU"}, {158, "SC", "Seychelles", "AF"}, {159, "SL", "Sierra Leone", "AF"},
	{160, "SG", "Singapore", "AS"}, {161, "SK", "Slovakia", "EU"}, {162, "SI", "Slovenia", "EU"},
	{163, "SB", "Solomon Islands", "OC"}, {164, "SO", "Somalia", "AF"}, {165, "ZA", "South Africa", "AF"},
	{166, "SS", "South Sudan", "AF"}, {167, "ES", "Spain", "EU"}, {168, "LK", "Sri Lanka", "AS"},
	{169, "SD", "Sudan", "AF"}, {170, "SR", "Suriname", "SA"}, {171, "SE", "Sweden", "EU"},
	{172, "CH", "Switzerland", "EU"}, {173, "SY", "Syria", "AS"}, {174, "TW", "Taiwan", "AS"},
	{175, "TJ", "Tajikistan", "AS"}, {176, "TZ", "Tanzania", "AF"}, {177, "TH", "Thailand", "AS"},
	{178, "TL", "Timor-Leste", "AS"}, {179, "TG", "Togo", "AF"}, {180, "TO", "Tonga", "OC"},
	{181, "TT", "Trinidad and Tobago", "NA"}, {182, "TN", "Tunisia", "AF"}, {183, "TR", "Turkey", "AS"},
	{184, "TM", "Turkmenistan", "AS"}, {185, "TV", "Tuvalu", "OC"}, {186, "UG", "Uganda", "AF"},
	{187, "UA", "Ukraine", "EU"}, {188, "AE", "United Arab Emirates", "AS"}, {189, "GB", "United Kingdom", "EU"},
	{190, "US", "United States", "NA"}, {191, "UY", "Uruguay", "SA"}, {192, "UZ", "Uzbekistan", "AS"},
	{193, "VU", "Vanuatu", "OC"}, {194, "VA", "Vatican City", "EU"}, {195, "VE", "Venezuela", "SA"},
	{196, "VN", "Vietnam", "AS"}, {197, "YE", "Yemen", "AS"}, {198, "ZM", "Zambia", "AF"},
	{199, "ZW", "Zimbabwe", "AF"}, {200, "XK", "Kosovo", "EU"},
}

var (
	codeToInfo map[string]CountryInfo
	idToInfo   map[uint16]CountryInfo
)

func init() {
	codeToInfo = make(map[string]CountryInfo, len(allCountries))
	idToInfo = make(map[uint16]CountryInfo, len(allCountries))
	for _, c := range allCountries {
		codeToInfo[c.Code] = c
		idToInfo[c.ID] = c
	}
}

func AllCountries() []CountryInfo {
	out := make([]CountryInfo, len(allCountries))
	copy(out, allCountries)
	return out
}

func CountryID(code string) (uint16, bool) {
	info, ok := codeToInfo[strings.ToUpper(strings.TrimSpace(code))]
	return info.ID, ok
}

func CountryCode(id uint16) (string, bool) {
	info, ok := idToInfo[id]
	return info.Code, ok
}
