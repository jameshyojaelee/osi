use osi_core::{ErrorCode::*, canonical::*, design::*, envelope::*, schema_gate::*};
use serde_json::{Value, json};
#[test]
fn seven_contracts_compile_and_close_roots() {
    for schema in [
        &APP, &REGISTRY, &DESIGN, &ENVELOPE, &HANDOFF, &RECIPE, &ERROR,
    ] {
        assert!(!schema.is_valid(&json!({"unexpected":true})));
    }
}
#[test]
#[allow(clippy::excessive_precision)] // RFC 8785 test vector.
fn jcs_vectors_utf16_and_nonfinite() {
    let v = json!({"numbers":[333333333.33333329,1e30,4.50,2e-3,1e-27,-0.0],"string":"\u{000f}\n\"\\/"});
    assert_eq!(
        canonical_json(&v).unwrap(),
        r#"{"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27,0],"string":"\u000f\n\"\\/"}"#
    );
    assert_eq!(
        canonical_json(&json!({"\u{e000}":1,"😀":2})).unwrap(),
        "{\"😀\":2,\"\u{e000}\":1}"
    );
    for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(canonical_json(&x).is_err());
        assert!(canonical_json(&vec![Some(x)]).is_err())
    }
    assert_eq!(
        sha256_hex("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        uuid::Uuid::parse_str(&uuid_v7()).unwrap().get_version_num(),
        7
    )
}
#[test]
fn closed_nested_corrections_and_strikes() {
    let schema = json!({"type":"object","additionalProperties":false,"properties":{"scale":{"type":"number","exclusiveMinimum":0}},"required":["scale"]});
    let args = json!({"sclae":1});
    let e = validate_args(&schema, &args).unwrap_err();
    assert_eq!(e.code, UnknownArgument);
    assert_eq!(e.did_you_mean, vec!["scale"]);
    assert_eq!(*e.corrected_args.clone().unwrap(), json!({"scale":1}));
    assert!(ERROR.is_valid(&serde_json::to_value(e).unwrap()));
    assert_eq!(
        validate_args(&schema, &json!({})).unwrap_err().code,
        MissingRequiredArgument
    );
    assert_eq!(
        validate_args(&schema, &json!({"scale":0}))
            .unwrap_err()
            .code,
        InvalidArgument
    );
    let nested = json!({"type":"object","properties":{"item":schema},"additionalProperties":false});
    let e = validate_args(&nested, &json!({"item":args})).unwrap_err();
    assert_eq!(*e.corrected_args.unwrap(), json!({"item":{"scale":1}}));
    assert!(closed_schema(&json!({"type":"object","additionalProperties":false,"properties":{"a":{"type":"object"}}})).is_err());
    let mut t = StrikeTracker::default();
    for i in 1..=3 {
        let e = t
            .validate("sess", "app", "tool", &schema, &args)
            .unwrap_err();
        assert_eq!(e.strike_count, Some(i));
        assert_eq!(e.code, if i == 3 { StopAndAsk } else { UnknownArgument });
        assert!(!e.executed);
    }
    assert_eq!(
        t.validate("other", "app", "tool", &schema, &args)
            .unwrap_err()
            .strike_count,
        Some(1)
    );
    assert_eq!(
        t.validate("sess", "app", "tool", &schema, &json!({"other":1}))
            .unwrap_err()
            .strike_count,
        Some(1)
    );
    t.validate("sess", "app", "tool", &schema, &json!({"scale":1}))
        .unwrap();
    assert_eq!(
        t.validate("sess", "app", "tool", &schema, &args)
            .unwrap_err()
            .strike_count,
        Some(1)
    );
}
fn design() -> Value {
    json!({"schemaVersion":"design.v1","experimentalUnit":"donor","unitVsCondition":"nested","source":"user_confirmed",
        "samples":[{"sampleId":"a","unitId":"X","condition":"A","role":"test"},
        {"sampleId":"b","unitId":"X","condition":"A","role":"test","technicalRepOf":"a"},
        {"sampleId":"c","unitId":"X","condition":"A","role":"test"},
        {"sampleId":"d","unitId":"Y","condition":"A","role":"excluded"}]})
}
#[test]
fn experimental_units_gate() {
    let mut v = design();
    // Single-condition / N=1 design is allowed descriptively (inferential=false) with biological_n == 1,
    // and refused for inferential comparison (no N=1 pseudoreplication).
    assert_eq!(
        validate_design(&v, false)
            .unwrap()
            .biological_n(None)
            .unwrap(),
        1
    );
    assert!(validate_design(&v, true).is_err());
    // Confirmed 2x2 design passes inferential validation with technical replicates collapsed.
    let confirmed_2x2 = json!({
        "schemaVersion":"design.v1","experimentalUnit":"donor","unitVsCondition":"nested","source":"user_confirmed",
        "samples":[
            {"sampleId":"a","unitId":"X1","condition":"A","role":"test"},
            {"sampleId":"b","unitId":"X1","condition":"A","role":"test","technicalRepOf":"a"},
            {"sampleId":"c","unitId":"X2","condition":"A","role":"test"},
            {"sampleId":"d","unitId":"Y1","condition":"B","role":"control_baseline"},
            {"sampleId":"e","unitId":"Y2","condition":"B","role":"control_baseline"},
            {"sampleId":"f","unitId":"Z","condition":"A","role":"excluded"}
        ]
    });
    assert_eq!(
        validate_design(&confirmed_2x2, true)
            .unwrap()
            .biological_n(None)
            .unwrap(),
        4
    );
    v["source"] = json!("inferred_from_filename");
    assert!(validate_design(&v, false).is_ok());
    assert_eq!(
        validate_design(&v, true).unwrap_err().code,
        DesignUnconfirmed
    );
    v["samples"][2]["condition"] = json!("B");
    assert_eq!(
        validate_design(&v, false).unwrap_err().code,
        DesignCrossedConflict
    );
    v["unitVsCondition"] = json!("crossed");
    assert_eq!(
        validate_design(&v, false)
            .unwrap()
            .biological_n(Some("B"))
            .unwrap(),
        1
    );
    v["samples"][1]["unitId"] = json!("Z");
    assert!(validate_design(&v, false).is_err());
    for id in ["007", "../a", "", "A.B"] {
        let mut v = design();
        v["samples"][0]["sampleId"] = json!(id);
        assert!(!DESIGN.is_valid(&v));
    }
}
#[test]
fn calibration_and_envelope() {
    let c = Calibration::from_units(None, Some(1.1481)).unwrap();
    assert_eq!(c.require_measured().unwrap(), 1. / 1.1481);
    assert!(Calibration::from_units(Some(0.5), Some(2.)).is_ok());
    assert_eq!(
        Calibration::from_units(Some(0.5), Some(3.))
            .unwrap_err()
            .code,
        CalibrationRefused
    );
    for x in [0., -1., f64::NAN, f64::INFINITY] {
        assert!(Calibration::from_units(None, Some(x)).is_err());
    }
    let c = Calibration::from_units(None, None).unwrap();
    assert_eq!(c.status, Status::Refused);
    assert_eq!(c.um_per_px, None);
    assert!(c.require_measured().is_err());
    let mut e = OsiRunEnvelope::new("imager", "measure", c);
    e.validate().unwrap();
    assert_eq!(e.style_contract.palette_colors, OKABE_ITO);
    e.style_contract.font_floor_pt = 6.9;
    assert!(e.validate().is_err());
    e.style_contract = StyleContract::default();
    e.calibration.um_per_px = Some(1.);
    assert!(e.validate().is_err());
    let mut state = StudyState::default();
    assert!(state.transition(StudyState::Unblinded).is_err());
    state.transition(StudyState::Locked).unwrap();
    state.transition(StudyState::Unblinded).unwrap();
    assert!(state.transition(StudyState::Locked).is_err());
}

#[test]
fn error_codes_match_the_contract_exactly() {
    #[rustfmt::skip]
    let codes = [
        "UNKNOWN_ARGUMENT", "MISSING_REQUIRED_ARGUMENT", "INVALID_ARGUMENT", "STOP_AND_ASK",
        "CALIBRATION_REFUSED", "DESIGN_UNCONFIRMED", "DESIGN_CROSSED_CONFLICT", "PRIVACY_DENIED",
        "STRICT_OFFLINE_BLOCKED", "PATH_TRAVERSAL", "APPROVAL_REQUIRED", "REPLAY_UNSUPPORTED",
        "COUNT_MISMATCH", "NO_ACTIVE_FALLBACK", "JOB_TIMEOUT", "JOB_CANCELLED",
        "SIGNATURE_VERIFICATION_FAILED", "SUBPROCESS_ERROR", "NOT_BUILT", "NOT_FOUND",
    ];
    let schema: Value =
        serde_json::from_str(include_str!("../../../schemas/error.v1.schema.json")).unwrap();
    assert_eq!(schema["properties"]["code"]["enum"], json!(codes));
    for code in codes {
        let parsed: osi_core::ErrorCode = serde_json::from_value(json!(code)).unwrap();
        let error = serde_json::to_value(osi_core::OsiError::new(parsed, "x")).unwrap();
        assert_eq!(error["code"], code);
        assert!(ERROR.is_valid(&error));
    }
}

#[test]
fn tuf_input_normalizes_to_the_error_v1_verification_code() {
    let input = json!({
        "schemaVersion": "error.v1",
        "code": "TUF_VERIFICATION_FAILED",
        "message": "Registry verification failed",
        "executed": false
    });
    assert!(!ERROR.is_valid(&input));
    let error: osi_core::OsiError = serde_json::from_value(input).unwrap();
    assert_eq!(error.code, SignatureVerificationFailed);
    let wire = serde_json::to_value(error).unwrap();
    assert_eq!(wire["code"], "SIGNATURE_VERIFICATION_FAILED");
    assert!(ERROR.is_valid(&wire));
}

fn dose_schema() -> Value {
    json!({"type": "object", "additionalProperties": false, "required": ["dose"],
        "properties": {"dose": {"type": "number"}, "n": {"type": "integer"}}})
}

#[test]
fn errors_name_the_argument_but_never_echo_its_value() {
    let message = |args: Value| validate_args(&dose_schema(), &args).unwrap_err().message;
    assert_eq!(message(json!({})), "Required argument missing: dose");
    assert_eq!(
        message(json!({"dose": "JANE-DOE"})),
        "Argument failed validation: dose"
    );
    assert_eq!(message(json!({"JANE-DOE": 1})), "Unrecognized argument");
    // `ph` is two edits from `n`. Suggest it, but do not rewrite the call.
    let e = validate_args(&dose_schema(), &json!({"dose": 1, "ph": 7})).unwrap_err();
    assert_eq!(e.did_you_mean, ["n"]);
    assert_eq!(e.corrected_args, None);
}

#[test]
fn changing_a_value_does_not_reset_the_strike_count() {
    let mut tracker = StrikeTracker::default();
    let mut strike = |args: Value| {
        let e = tracker
            .validate("s", "app", "tool", &dose_schema(), &args)
            .unwrap_err();
        (e.code, e.strike_count.unwrap())
    };
    assert_eq!(strike(json!({"dsoe": 1})), (UnknownArgument, 1));
    assert_eq!(strike(json!({"dsoe": 2})), (UnknownArgument, 2));
    assert_eq!(strike(json!({"dsoe": 3})), (StopAndAsk, 3));
    assert_eq!(strike(json!({"dsoe": 4})), (StopAndAsk, 3));
    // Different mistakes start again.
    assert_eq!(strike(json!({"other": 1})), (UnknownArgument, 1));
    assert_eq!(strike(json!({"another": 1})), (UnknownArgument, 1));
    assert_eq!(strike(json!({"dose": "x"})), (InvalidArgument, 1));
    assert_eq!(strike(json!({"dose": 1, "n": "x"})), (InvalidArgument, 1));
}

#[test]
fn policy_failures_count_even_when_arguments_are_valid() {
    let mut tracker = StrikeTracker::default();
    let args = json!({"dose": 1});
    let refused = || osi_core::OsiError::new(CalibrationRefused, "No scale");
    for (code, count) in [
        (CalibrationRefused, 1),
        (CalibrationRefused, 2),
        (StopAndAsk, 3),
    ] {
        tracker
            .validate("s", "app", "tool", &dose_schema(), &args)
            .unwrap();
        let e = tracker.record_failure("s", "app", "tool", refused());
        assert_eq!((e.code, e.strike_count), (code, Some(count)));
    }
    tracker.record_success("s", "app", "tool");
    let e = tracker.record_failure("s", "app", "tool", refused());
    assert_eq!(e.strike_count, Some(1));
}
