//! Development certificate authority.

use crate::cli::CaCmd;

pub(crate) fn ca(c: CaCmd) -> anyhow::Result<()> {
    match c {
        CaCmd::Init { dir } => {
            let ca = keyden_pki::DevCa::generate()?;
            ca.init_dir(&dir)?;
            println!("dev CA initialized in {}", dir.display());
            println!("  ca.crt / ca.key      — root CA");
            println!("  server.crt/.key      — broker server cert (localhost)");
            println!("  client.crt/.key      — example workload cert");
            Ok(())
        }
        CaCmd::Issue {
            ca_dir,
            name,
            out,
            spiffe_id,
        } => {
            let ca = keyden_pki::DevCa::load(&ca_dir)
                .map_err(|e| anyhow::anyhow!("cannot load CA from {}: {e}", ca_dir.display()))?;
            let mut sans = vec![rcgen::SanType::DnsName(
                rcgen::Ia5String::try_from(name.as_str())
                    .map_err(|_| anyhow::anyhow!("invalid name '{name}'"))?,
            )];
            if let Some(uri) = &spiffe_id {
                sans.push(rcgen::SanType::URI(
                    rcgen::Ia5String::try_from(uri.as_str())
                        .map_err(|_| anyhow::anyhow!("invalid spiffe id '{uri}'"))?,
                ));
            }
            let leaf = ca.issue(&name, sans)?;
            std::fs::create_dir_all(&out)?;
            std::fs::write(out.join(format!("{name}.crt")), &leaf.cert_pem)?;
            std::fs::write(out.join(format!("{name}.key")), &leaf.key_pem)?;
            println!("issued {name}.crt / {name}.key in {}", out.display());
            if let Some(u) = &spiffe_id {
                println!("  SPIFFE SAN: {u}");
            }
            Ok(())
        }
    }
}
