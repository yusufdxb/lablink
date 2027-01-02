//! Who may take part in a relay's local ROS domain. Whatever is published
//! there on a permitted topic reaches the robot, so being able to send a
//! packet to this computer, or having an account on it, must not be enough.
//! Every connection has keys of its own (ROS security, SROS 2): each program
//! proves that it has them before DDS exchanges anything with it.
//!
//! They are made by ROS's own tool in the environment they are for. The
//! authority that signed them is never stored, so no more can be made. They
//! are files only this user can read, and go with `ros disconnect`.

use crate::script::{ENCLAVE, END};
use crate::spec::EnvSpec;
use lablink_core::ssh::shell_quote;
use std::collections::BTreeMap;
use std::path::Path;

/// What DDS needs of an enclave, and nothing that could sign another.
pub const FILES: [&str; 6] = [
    "identity_ca.cert.pem",
    "cert.pem",
    "key.pem",
    "permissions_ca.cert.pem",
    "governance.p7s",
    "permissions.p7s",
];

const DUMP: &str = r#"import json, os, sys
d = sys.argv[1]
print("@@keys " + json.dumps({n: open(os.path.join(d, n)).read() for n in sys.argv[2:]}))
"#;

/// `ros2` with the signature that SROS 2 itself makes from Jazzy on.
const SIGN: &str = r#"import sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7
import cryptography.hazmat.bindings.openssl.binding
import sros2._utilities as u
def sign(cert, key, data):
    o = pkcs7.PKCS7Options
    b = pkcs7.PKCS7SignatureBuilder().set_data(data).add_signer(cert, key, hashes.SHA256())
    return b.sign(serialization.Encoding.SMIME, [o.Text, o.DetachedSignature])
u._sign_bytes = sign
from ros2cli.cli import main
sys.exit(main(argv=sys.argv[1:]))
"#;

/// All of them are there.
pub fn complete(dir: &Path) -> bool {
    let e = dir.join("enclaves").join(ENCLAVE);
    FILES.iter().all(|n| e.join(n).is_file())
}

/// Makes keys in a directory that is gone when this ends, and prints them.
pub fn make_script(spec: &EnvSpec) -> String {
    let q = crate::script::QueryEnv {
        root: spec.runtime.root().map(str::to_string),
        domain: Some(spec.domain),
        ..crate::script::QueryEnv::new(&spec.distro)
    };
    // Humble's tool signs through a part of `cryptography` that newer versions
    // do not have. In a Conda prefix there are only those.
    let ros2 = match spec.runtime.root() {
        Some(_) => format!("python3 -I -c {}", shell_quote(SIGN)),
        None => "ros2".into(),
    };
    let body = format!(
        "{}umask 077; d=$(mktemp -d) || exit 1; trap 'rm -rf \"$d\"' EXIT; \
         {ros2} security create_keystore \"$d/k\" >/dev/null && \
         {ros2} security create_enclave \"$d/k\" /{ENCLAVE} >/dev/null && \
         python3 -I -c {} \"$d/k/enclaves/{ENCLAVE}\" {}",
        q.tool_prelude(),
        shell_quote(DUMP),
        FILES.join(" ")
    );
    format!(
        "cd /; timeout -k 2 60 bash --norc --noprofile -c {} 2>&1\necho {END}\n",
        shell_quote(&body)
    )
}

pub fn parse(out: &str) -> Result<Vec<(&'static str, Vec<u8>)>, String> {
    let made = out
        .lines()
        .find_map(|l| l.strip_prefix("@@keys "))
        .and_then(|j| serde_json::from_str::<BTreeMap<String, String>>(j).ok());
    let Some(made) = made else {
        let why = out.lines().rfind(|l| !l.is_empty() && *l != END);
        let detail: String = why.unwrap_or("no output").chars().take(300).collect();
        let missing_pkg = out.contains("invalid choice: 'security'")
            || out.contains("No module named 'sros2'")
            || out.contains("ros2: command not found");
        return Err(if missing_pkg {
            format!(
                "cannot protect the relay's local ROS domain, so no relay is started: ROS's security tool is not installed (install ros-<distribution>-sros2): {detail}"
            )
        } else {
            format!(
                "cannot protect the relay's local ROS domain, so no relay is started: ROS's security tool failed: {detail}"
            )
        });
    };
    FILES
        .iter()
        .map(|n| match made.get(*n) {
            Some(t) if !t.is_empty() => Ok((*n, t.clone().into_bytes())),
            _ => Err(format!("ROS's security tool made no {n}")),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_signing_authority_is_never_kept() {
        assert!(!FILES.iter().any(|f| f.contains("ca.key")));
        let mut s = crate::spec::tests::spec();
        s.relay = true;
        let t = make_script(&s);
        assert!(t.contains("umask 077") && t.contains("trap") && t.contains("ROS_DOMAIN_ID=7"));
        assert!(t.contains("PYTHONNOUSERSITE=1"));
        assert!(t.contains("python3 -I -c"));
        assert!(!t.contains("ca.key"));
    }

    #[test]
    fn missing_or_empty_keys_are_an_error() {
        let missing = parse(
            "ros2: error: argument Call `ros2 <command> -h`: invalid choice: 'security'\n@@ll:end@@\n",
        )
        .unwrap_err();
        assert!(missing.contains("invalid choice") && missing.contains("sros2"));

        let runtime_err = parse(
            "Traceback (most recent call last):\nTypeError: curve must be an EllipticCurve instance\n@@ll:end@@\n",
        )
        .unwrap_err();
        assert!(
            runtime_err.contains("EllipticCurve") && !runtime_err.contains("is not installed"),
            "{runtime_err}"
        );

        let mut all: BTreeMap<_, _> = FILES.iter().map(|n| (*n, "x")).collect();
        let text =
            |m: &BTreeMap<&str, &str>| format!("@@keys {}\n", serde_json::to_string(m).unwrap());
        assert_eq!(parse(&text(&all)).unwrap().len(), 6);
        all.insert("key.pem", "");
        assert!(parse(&text(&all)).unwrap_err().contains("key.pem"));
    }
}
