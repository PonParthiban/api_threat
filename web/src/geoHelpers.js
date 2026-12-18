export const REGION_DEFS = [
  { id: "na", label: "North America", shortLabel: "North America" },
  { id: "eu", label: "Europe", shortLabel: "Europe" },
  { id: "apac", label: "APAC", shortLabel: "APAC" },
  { id: "mea", label: "MEA", shortLabel: "MEA" },
  { id: "latam", label: "LATAM", shortLabel: "LATAM" },
];

// Maps AlienVault OTX / ISO country spellings to Natural Earth 110m feature properties.name.
const OTX_TO_MAP_NAME = {
  "united states": "United States of America",
  "united states of america": "United States of America",
  "usa": "United States of America",
  "russian federation": "Russia",
  "russia": "Russia",
  "united kingdom of great britain and northern ireland": "United Kingdom",
  "united kingdom": "United Kingdom",
  "uk": "United Kingdom",
  "korea, republic of": "South Korea",
  "republic of korea": "South Korea",
  "south korea": "South Korea",
  "korea, democratic people's republic of": "North Korea",
  "democratic people's republic of korea": "North Korea",
  "north korea": "North Korea",
  "iran, islamic republic of": "Iran",
  "iran": "Iran",
  "viet nam": "Vietnam",
  "vietnam": "Vietnam",
  "türkiye": "Turkey",
  "turkiye": "Turkey",
  "turkey": "Turkey",
  "taiwan": "Taiwan",
  "taiwan, province of china": "Taiwan",
  "czech republic": "Czechia",
  "czechia": "Czechia",
  "venezuela, bolivarian republic of": "Venezuela",
  "venezuela": "Venezuela",
  "syrian arab republic": "Syria",
  "syria": "Syria",
  "moldova, republic of": "Moldova",
  "moldova": "Moldova",
  "north macedonia": "Macedonia",
  "macedonia": "Macedonia",
  "bosnia and herzegovina": "Bosnia and Herz.",
  "bosnia and herz.": "Bosnia and Herz.",
  "lao people's democratic republic": "Laos",
  "laos": "Laos",
  "tanzania, united republic of": "Tanzania",
  "tanzania": "Tanzania",
  "bolivia, plurinational state of": "Bolivia",
  "bolivia": "Bolivia",
  "brunei darussalam": "Brunei",
  "brunei": "Brunei",
  "dominican republic": "Dominican Rep.",
  "dominican rep.": "Dominican Rep.",
  "central african republic": "Central African Rep.",
  "central african rep.": "Central African Rep.",
  "congo, democratic republic of the": "Dem. Rep. Congo",
  "democratic republic of the congo": "Dem. Rep. Congo",
  "dem. rep. congo": "Dem. Rep. Congo",
  "equatorial guinea": "Eq. Guinea",
  "eq. guinea": "Eq. Guinea",
  "south sudan": "S. Sudan",
  "s. sudan": "S. Sudan",
  "western sahara": "W. Sahara",
  "w. sahara": "W. Sahara",
  "eswatini": "eSwatini",
  "swaziland": "eSwatini",
  "côte d'ivoire": "Côte d'Ivoire",
  "cote d'ivoire": "Côte d'Ivoire",
  "palestine, state of": "Palestine",
  "palestine": "Palestine",
  "solomon islands": "Solomon Is.",
  "falkland islands": "Falkland Is.",
  "falkland islands (malvinas)": "Falkland Is.",
};

const REGION_KEYWORDS = [
  {
    id: "na",
    match: ["united states", "canada", "greenland", "bermuda", "saint pierre"],
  },
  {
    id: "latam",
    match: [
      "mexico",
      "brazil",
      "argentina",
      "chile",
      "colombia",
      "peru",
      "venezuela",
      "ecuador",
      "bolivia",
      "paraguay",
      "uruguay",
      "guyana",
      "suriname",
      "french guiana",
      "costa rica",
      "panama",
      "guatemala",
      "honduras",
      "el salvador",
      "nicaragua",
      "belize",
      "cuba",
      "dominican",
      "puerto rico",
      "haiti",
      "jamaica",
      "trinidad",
      "bahamas",
      "barbados",
      "curaçao",
      "curacao",
      "cayman",
      "anguilla",
      "antigua",
      "aruba",
      "dominica",
      "grenada",
      "guadeloupe",
      "martinique",
      "saint kitts",
      "saint lucia",
      "saint martin",
      "turks and caicos",
      "virgin islands",
    ],
  },
  {
    id: "eu",
    match: [
      "united kingdom",
      "great britain",
      "germany",
      "france",
      "italy",
      "spain",
      "netherlands",
      "poland",
      "austria",
      "belgium",
      "switzerland",
      "sweden",
      "norway",
      "finland",
      "denmark",
      "ireland",
      "portugal",
      "czech",
      "romania",
      "greece",
      "ukraine",
      "hungary",
      "slovakia",
      "slovenia",
      "croatia",
      "russia",
      "belarus",
      "estonia",
      "latvia",
      "lithuania",
      "bulgaria",
      "serbia",
      "albania",
      "moldova",
      "macedonia",
      "bosnia",
      "montenegro",
      "kosovo",
      "iceland",
      "luxembourg",
      "cyprus",
      "malta",
      "andorra",
      "monaco",
      "san marino",
      "liechtenstein",
      "faroe",
      "isle of man",
      "jersey",
      "guernsey",
      "georgia",
      "armenia",
      "azerbaijan",
    ],
  },
  {
    id: "mea",
    match: [
      "israel",
      "saudi",
      "united arab emirates",
      "qatar",
      "turkey",
      "türkiye",
      "turkiye",
      "iran",
      "iraq",
      "syria",
      "palestine",
      "lebanon",
      "jordan",
      "kuwait",
      "oman",
      "bahrain",
      "yemen",
      "egypt",
      "morocco",
      "algeria",
      "tunisia",
      "libya",
      "western sahara",
      "south africa",
      "nigeria",
      "kenya",
      "ethiopia",
      "angola",
      "ghana",
      "mozambique",
      "tanzania",
      "uganda",
      "rwanda",
      "zambia",
      "zimbabwe",
      "botswana",
      "namibia",
      "cameroon",
      "senegal",
      "madagascar",
      "sudan",
      "djibouti",
      "malawi",
      "mali",
      "niger",
      "chad",
      "burkina",
      "congo",
      "benin",
      "burundi",
      "cabo verde",
      "comoros",
      "côte d'ivoire",
      "cote d'ivoire",
      "equatorial guinea",
      "eswatini",
      "gabon",
      "gambia",
      "guinea",
      "lesotho",
      "liberia",
      "mauritania",
      "mauritius",
      "sierra leone",
      "somalia",
      "togo",
    ],
  },
  {
    id: "apac",
    match: [
      "india",
      "japan",
      "china",
      "korea",
      "australia",
      "singapore",
      "taiwan",
      "thailand",
      "indonesia",
      "viet nam",
      "vietnam",
      "malaysia",
      "philippines",
      "new zealand",
      "pakistan",
      "bangladesh",
      "hong kong",
      "macao",
      "sri lanka",
      "nepal",
      "bhutan",
      "myanmar",
      "cambodia",
      "lao",
      "brunei",
      "maldives",
      "mongolia",
      "afghanistan",
      "kazakhstan",
      "uzbekistan",
      "kyrgyzstan",
      "tajikistan",
      "turkmenistan",
      "papua new guinea",
      "fiji",
      "new caledonia",
      "timor-leste",
      "solomon",
      "vanuatu",
      "samoa",
      "guam",
      "palau",
      "kiribati",
      "micronesia",
      "norfolk island",
      "mariana",
      "french polynesia",
      "british indian ocean territory",
    ],
  },
];

export function classifyCountryRegion(countryName) {
  const norm = String(countryName || "").trim().toLowerCase();
  if (!norm) return "other";
  for (const r of REGION_KEYWORDS) {
    if (r.match.some((needle) => norm.includes(needle))) {
      return r.id;
    }
  }
  return "other";
}

export function canonicalizeMapCountryName(countryName, featureNamesSet = null) {
  const trimmed = String(countryName || "").trim();
  if (!trimmed) return "";
  const lower = trimmed.toLowerCase();
  if (OTX_TO_MAP_NAME[lower]) {
    const mapped = OTX_TO_MAP_NAME[lower];
    if (!featureNamesSet || featureNamesSet.has(mapped)) {
      return mapped;
    }
  }
  if (featureNamesSet) {
    for (const candidate of featureNamesSet) {
      if (candidate.toLowerCase() === lower) {
        return candidate;
      }
    }
    return "";
  }
  return trimmed;
}

export function buildCountryActivityIndex(countries, mapFeatureNames = []) {
  const featureSet = new Set(mapFeatureNames);
  const sortedCountries = [...(Array.isArray(countries) ? countries : [])]
    .filter((item) => item && String(item.value || "").trim() && Number(item.count) > 0)
    .map((item) => ({ value: String(item.value).trim(), count: Number(item.count) }))
    .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value));

  const regionTotals = {
    na: 0,
    eu: 0,
    apac: 0,
    mea: 0,
    latam: 0,
    other: 0,
    totalMentions: 0,
  };
  const countryByMapName = new Map();
  const unmappedTerritories = [];

  for (const item of sortedCountries) {
    const rid = classifyCountryRegion(item.value);
    regionTotals[rid] += item.count;
    regionTotals.totalMentions += item.count;

    const mapName = canonicalizeMapCountryName(
      item.value,
      featureSet.size > 0 ? featureSet : null,
    );
    if (!mapName) {
      unmappedTerritories.push(item);
      continue;
    }

    const existing = countryByMapName.get(mapName);
    if (!existing) {
      countryByMapName.set(mapName, {
        mapName,
        totalMentions: item.count,
        primaryValue: item.value,
        variants: [item],
      });
    } else {
      existing.totalMentions += item.count;
      existing.variants.push(item);
      if (item.count > existing.variants[0].count) {
        existing.primaryValue = item.value;
      }
    }
  }

  let maxMapCount = 0;
  for (const entry of countryByMapName.values()) {
    if (entry.totalMentions > maxMapCount) {
      maxMapCount = entry.totalMentions;
    }
  }

  return {
    sortedCountries,
    regionTotals,
    countryByMapName,
    unmappedTerritories,
    maxMapCount,
  };
}

export function buildIntensityScale(maxCount) {
  const maxVal = Number(maxCount) || 0;
  if (maxVal <= 0) {
    return {
      tiers: [
        { level: 0, label: "No data", cssFill: "var(--surface-high)" },
      ],
      levelForCount: () => 0,
      fillForCount: () => "var(--surface-high)",
    };
  }

  // Square-root cutoffs keep both moderate counts and top peaks visually distinguishable.
  const t1 = Math.max(1, Math.round(maxVal * 0.0625)); // (0.25)^2
  const t2 = Math.max(t1 + 1, Math.round(maxVal * 0.25)); // (0.50)^2
  const t3 = Math.max(t2 + 1, Math.round(maxVal * 0.5625)); // (0.75)^2

  const tiers = [
    { level: 0, label: "No data", cssFill: "var(--surface-high)" },
    { level: 1, label: `1–${t1}`, cssFill: "var(--geo-scale-1)" },
    { level: 2, label: `${t1 + 1}–${t2}`, cssFill: "var(--geo-scale-2)" },
    { level: 3, label: `${t2 + 1}–${t3}`, cssFill: "var(--geo-scale-3)" },
    { level: 4, label: `${t3 + 1}+`, cssFill: "var(--geo-scale-4)" },
  ];

  const levelForCount = (count) => {
    const n = Number(count) || 0;
    if (n <= 0) return 0;
    if (n <= t1) return 1;
    if (n <= t2) return 2;
    if (n <= t3) return 3;
    return 4;
  };

  const fillForCount = (count) => tiers[levelForCount(count)].cssFill;

  return { tiers, levelForCount, fillForCount };
}

export function resolveCountryFilterMatch(mapEntry, activeCountry) {
  if (!mapEntry) return "";
  const activeLower = String(activeCountry || "").trim().toLowerCase();
  if (activeLower) {
    const matched = mapEntry.variants.find((v) => v.value.toLowerCase() === activeLower);
    if (matched) return matched.value;
  }
  return mapEntry.primaryValue;
}
