#![forbid(unsafe_code)]

use threatscope_retrieval::config::RetrievalConfig;
use threatscope_retrieval::db::load_pulses_from_pg;
use threatscope_retrieval::index::{RetrieveRequest, SearchIndex};

struct BenchmarkCase {
    id: usize,
    query: &'static str,
    country: &'static str,
    industry: &'static str,
    modified_from: &'static str,
    modified_to: &'static str,
    expected_any_of: &'static [&'static str],
    expect_empty: bool,
}

#[tokio::test]
#[ignore = "Requires local PostgreSQL with alienvault_db via RETRIEVAL_DATABASE_URL / DATABASE_URL"]
async fn benchmark_20_real_questions() {
    let cfg = RetrievalConfig::load().expect("load retrieval config");
    let pulses = load_pulses_from_pg(&cfg.database_url)
        .await
        .expect("load real pulses read-only");
    assert!(
        !pulses.is_empty(),
        "expected non-empty pulses table for real benchmark"
    );

    let index = SearchIndex::build(pulses);
    let stats = index.stats();
    println!(
        "Loaded real index: pulses={} indicators={} build_ms={} rss_mb={:.2}",
        stats.pulses_indexed,
        stats.indicators_indexed,
        stats.build_duration_ms,
        (stats.rss_bytes as f64) / (1024.0 * 1024.0)
    );

    let cases = [
        BenchmarkCase {
            id: 1,
            query: "Which pulse reports Critical ASP.NET and IIS vulnerabilities?",
            country: "",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b2265bc8f621f89cfbb5f3d"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 2,
            query: "Show pulses mentioning Holiday Phishing 2026 for SOC Readiness",
            country: "",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b216ee5f34f6598a36cdd5b"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 3,
            query: "Tell me about TerminalFix clickfix lure and lateral movement",
            country: "",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b216ee6e4c6f43562dcad7e"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 4,
            query: "Find pulses on Contagious Interview OtterCandy etherhiding",
            country: "",
            industry: "Finance",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b216f30348311ba39a701fb"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 5,
            query: "What pulses discuss Camouflaged ARTEX against LLM gateways and gift card vendors?",
            country: "",
            industry: "Retail",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b21ac5b617dd276a0616b8b"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 6,
            query: "Fake GitHub game cheats Roblox executors ClickFix infostealer",
            country: "",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b21ac5c8f01342250245495"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 7,
            query: "VZLoader backdoor fake FTK Imager download",
            country: "",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b2247c975b8ac5aebd4ce95"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 8,
            query: "What happens in hxxp://betterofhealth[.]com:443/api/v3/information/geoip?",
            country: "",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b2247c975b8ac5aebd4ce95"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 9,
            query: "Agent Takeout Hugging Face model Monero miner",
            country: "",
            industry: "Technology",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b2247c9f88c907539de098b"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 10,
            query: "Orion Ransomware Group leak site victims",
            country: "United States of America",
            industry: "Finance",
            modified_from: "2026-12-01",
            modified_to: "2026-12-17",
            expected_any_of: &["6b224c79245f98d0f92c6f7e"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 11,
            query: "MetaEncryptor Ransomware Group healthcare targeting",
            country: "United States of America",
            industry: "Healthcare",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b224c79da4da8977844160e"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 12,
            query: "NodeLinkRAT North Korea anotepad abuse",
            country: "",
            industry: "Government",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6afab9d57e1e0bda6f30aa7e"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 13,
            query: "Which pulse contains IPv4 185[.]87[.]255[.]214?",
            country: "",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b2133ad7b32c9d18067dfa6"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 14,
            query: "Look up defanged domain shiplyx[.]net and CVE-2026-49772",
            country: "Germany",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b2133ad7b32c9d18067dfa6"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 15,
            query: "Check SHA256 9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28",
            country: "",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b2133ae70aa780b3c3998fa"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 16,
            query: "Bex supply chain attack kubernetes secrets T1213.002",
            country: "",
            industry: "Technology",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b214b7acb962e585ea0db44"],
            expect_empty: false,
        },
        BenchmarkCase {
            id: 17,
            query: "Mailbird email client installers bleakmidnight[.]com CVE-2026-145693",
            country: "",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &["6b20fa72199094c94e44c8a7"],
            expect_empty: false,
        },
        // Three negative questions expected to return nothing.
        BenchmarkCase {
            id: 18,
            query: "what are all the recent threat pulses please",
            country: "",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &[],
            expect_empty: true,
        },
        BenchmarkCase {
            id: 19,
            query: "Check hxxps://nonexistent-canary-ioc-998877[.]invalid/beacon",
            country: "",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &[],
            expect_empty: true,
        },
        BenchmarkCase {
            id: 20,
            query: "Orion Ransomware Group in Antarctica",
            country: "Antarctica",
            industry: "",
            modified_from: "",
            modified_to: "",
            expected_any_of: &[],
            expect_empty: true,
        },
    ];

    let mut passed = 0usize;
    for tc in &cases {
        let res = index
            .search(&RetrieveRequest {
                query: tc.query.to_string(),
                country: tc.country.to_string(),
                industry: tc.industry.to_string(),
                modified_from: tc.modified_from.to_string(),
                modified_to: tc.modified_to.to_string(),
                sort_by: String::new(),
            })
            .expect("valid benchmark query");

        let top_ids: Vec<String> = res.results.iter().map(|r| r.pulse_id.clone()).collect();
        let ok = if tc.expect_empty {
            top_ids.is_empty()
        } else {
            tc.expected_any_of
                .iter()
                .any(|exp| top_ids.iter().any(|got| got == exp))
        };
        if ok {
            passed += 1;
        }
        println!(
            "Q{:02} [{}]: query={:?} expected={:?} got={:?}",
            tc.id,
            if ok { "PASS" } else { "MISS" },
            tc.query,
            if tc.expect_empty {
                vec![]
            } else {
                tc.expected_any_of.to_vec()
            },
            top_ids
        );
    }

    println!("Benchmark Top-3 Score: {passed}/{}", cases.len());
    assert_eq!(passed, cases.len(), "all 20 benchmark questions should match expectation");
}
