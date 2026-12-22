//! Des réponses qu'un assistant lit d'un trait : les longues listes sont coupées avec leur total,
//! ou données sur demande. Une flotte réelle (400 cibles) donnait 268 000 caractères de synthèse.

use std::collections::HashMap;

use serde_json::{Map, Value, json};

/// Les identifiants (CVE, avis, paquets) montrés d'une liste ; le total est à côté
const MAX_IDS: usize = 5;

/// Coupe la liste `k` d'un objet, et note son total dans `<k>_total` si elle dépassait
fn cut(o: &mut Map<String, Value>, k: &str) {
    let Some(list) = o.get_mut(k).and_then(Value::as_array_mut) else { return };
    let n = list.len();
    if n > MAX_IDS {
        list.truncate(MAX_IDS);
        o.insert(format!("{k}_total"), json!(n));
    }
}

/// Quelles cibles de la synthèse montrer
#[derive(Default)]
pub struct TargetPage {
    /// Les lister, sinon seulement les compter
    pub show: bool,
    pub node: String,
    pub project: String,
    pub query: String,
    pub limit: usize,
    pub offset: usize,
}

impl TargetPage {
    fn keeps(&self, t: &Value) -> bool {
        let text = |k: &str| t[k].as_str().unwrap_or("");
        let app = t.pointer("/coolify/name").and_then(Value::as_str).unwrap_or("");
        let q = self.query.to_lowercase();
        (self.node.is_empty() || text("node") == self.node)
            && (self.project.is_empty() || project_of(t) == self.project)
            && (q.is_empty()
                || [text("id"), text("name"), app, project_of(t)].iter().any(|x| x.to_lowercase().contains(&q)))
    }
}

fn project_of(t: &Value) -> &str {
    [t["project"].as_str(), t.pointer("/coolify/project").and_then(Value::as_str)]
        .into_iter()
        .flatten()
        .find(|p| !p.is_empty())
        .unwrap_or("")
}

/// Une cible en une ligne ; le reste est dans `argonis_target`
fn target_line(t: &Value) -> Value {
    let mut o = Map::new();
    for k in ["id", "node", "kind", "name", "project_label", "cluster_name", "folder", "relevant", "noise"] {
        if let Some(v) = t.get(k).filter(|v| !v.is_null() && *v != "") {
            o.insert(k.into(), v.clone());
        }
    }
    if let Some(app) = t.pointer("/coolify/name").filter(|v| *v != "") {
        o.insert("application".into(), app.clone());
    }
    if !project_of(t).is_empty() {
        o.insert("project".into(), json!(project_of(t)));
    }
    Value::Object(o)
}

/// La synthèse sans ses cibles : comptées (`targets_total`), et par pages si `page` les demande
pub fn summary(v: &mut Value, page: &TargetPage) {
    let Some(o) = v.as_object_mut() else { return };
    if let Some(patches) = o.get_mut("patches").and_then(Value::as_array_mut) {
        for p in patches.iter_mut().filter_map(Value::as_object_mut) {
            cut(p, "ids");
        }
    }
    let all = match o.remove("targets") {
        Some(Value::Array(ts)) => ts,
        _ => Vec::new(),
    };
    let kept: Vec<&Value> = all.iter().filter(|t| page.keeps(t)).collect();
    o.insert("targets_total".into(), json!(kept.len()));
    if !page.show {
        o.insert(
            "targets_hint".into(),
            json!("les cibles : argonis_summary targets=true (par pages), ou un filtre node, project, query"),
        );
        return;
    }
    let shown: Vec<Value> = kept.iter().skip(page.offset).take(page.limit).map(|t| target_line(t)).collect();
    let next = page.offset + shown.len();
    if !shown.is_empty() && next < kept.len() {
        o.insert("next_offset".into(), json!(next));
    }
    o.insert("targets".into(), Value::Array(shown));
}

/// Réunit les versions d'un même paquet touchées par la même faille sur une cible (même correctif,
/// même décision), coupe les longues listes, et dit `fix_available` pour un serveur d'avant la v0.22
pub fn findings(v: &mut Value) {
    let Some(list) = v.get_mut("findings").and_then(Value::as_array_mut) else { return };
    let mut out: Vec<Value> = Vec::with_capacity(list.len());
    let mut at: HashMap<Vec<String>, usize> = HashMap::new();
    for mut f in std::mem::take(list) {
        let key: Vec<String> = ["target_id", "ecosystem", "package", "vuln_id", "fixed", "status", "relevance"]
            .iter()
            .map(|k| f.get(*k).and_then(Value::as_str).unwrap_or("").to_owned())
            .collect();
        if let Some(first) = at.get(&key).and_then(|i| out.get_mut(*i)) {
            add_version(first, f.get("version").unwrap_or(&Value::Null));
            continue;
        }
        if let Some(o) = f.as_object_mut() {
            for k in ["cves", "advisories", "binaries"] {
                cut(o, k);
            }
            let fixed = o.get("fixed").and_then(Value::as_str).is_some_and(|x| !x.is_empty());
            o.entry("fix_available").or_insert(Value::Bool(fixed));
        }
        at.insert(key, out.len());
        out.push(f);
    }
    *list = out;
}

/// Ajoute une version à un constat, dans `versions` dès qu'il y en a deux
fn add_version(f: &mut Value, version: &Value) {
    if f["version"] == *version {
        return;
    }
    if let Some(vs) = f.get_mut("versions").and_then(Value::as_array_mut) {
        if !vs.contains(version) {
            vs.push(version.clone());
        }
        return;
    }
    let first = f["version"].clone();
    if let Some(o) = f.as_object_mut() {
        o.insert("versions".into(), json!([first, version]));
    }
}

/// Retire des signaux clos les étapes « ce n'est pas moi » : elles n'attendent plus de geste
pub fn intrusion(v: &mut Value) {
    for g in v.get_mut("signals").and_then(Value::as_array_mut).into_iter().flatten() {
        if g["closed"] == true
            && let Some(o) = g.as_object_mut()
        {
            o.remove("not_me");
        }
    }
}

/// L'historique : la courbe jour par jour seulement sur demande, sans les jours non relevés à -1
pub fn history(v: &mut Value, days: bool) {
    let Some(o) = v.as_object_mut() else { return };
    if !days {
        o.remove("days");
        return;
    }
    for d in o.get_mut("days").and_then(Value::as_array_mut).into_iter().flatten().filter_map(Value::as_object_mut) {
        for k in ["open", "urgent"] {
            if d.get(k).and_then(Value::as_i64).is_some_and(|n| n < 0) {
                d.remove(k);
            }
        }
    }
}

/// Ce que les réglages portent en plus de leurs champs, chacun une section : états et listes
const EXTRAS: [&str; 6] = ["test_alert", "report", "connector_test", "pr_sync", "repo_catalog", "update"];

/// Les réglages d'une section, ou, sans section, la liste des sections et ce qui a été réglé.
/// Err : la section n'existe pas, avec celles qui existent.
pub fn settings(v: &mut Value, section: &str) -> Result<(), String> {
    let Some(o) = v.as_object_mut() else { return Ok(()) };
    let empty = Vec::new();
    let fields = o.get("fields").and_then(Value::as_array).unwrap_or(&empty);
    if section == "all" {
        return Ok(());
    }
    let mut groups: Vec<&str> = Vec::new();
    for g in fields.iter().filter_map(|f| f["group"].as_str()) {
        if !groups.contains(&g) {
            groups.push(g);
        }
    }
    let extras: Vec<&str> = EXTRAS.into_iter().filter(|k| o.contains_key(*k)).collect();
    let sections: Vec<&str> = groups.iter().copied().chain(extras.iter().copied()).collect();
    let mut out = Map::new();
    if let Some(s) = o.get("server") {
        out.insert("server".into(), s.clone());
    }
    if section.is_empty() {
        let list: Vec<Value> = groups
            .iter()
            .map(|g| {
                let of: Vec<&str> =
                    fields.iter().filter(|f| f["group"] == *g).filter_map(|f| f["key"].as_str()).collect();
                json!({"section": g, "keys": of})
            })
            .chain(extras.iter().map(|k| json!({"section": k})))
            .collect();
        out.insert("sections".into(), Value::Array(list));
        out.insert(
            "hint".into(),
            json!("argonis_settings section=… donne les valeurs d'une section ; section=all, tout (lourd)"),
        );
    } else if groups.contains(&section) {
        let of: Vec<Value> = fields.iter().filter(|f| f["group"] == section).cloned().collect();
        out.insert("fields".into(), Value::Array(of));
    } else if let Some(x) = extras.contains(&section).then(|| o.get(section)).flatten() {
        out.insert(section.to_owned(), x.clone());
    } else if let Some(f) = fields.iter().find(|f| f["key"] == section) {
        out.insert("fields".into(), json!([f]));
    } else {
        return Err(format!("section inconnue : {section} (sections : {}, ou une clé)", sections.join(", ")));
    }
    *v = Value::Object(out);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_big_fleet_fits_in_one_answer() {
        let targets: Vec<Value> = (0..430)
            .map(|i| json!({"id": format!("n/{i}"), "node": "n", "name": format!("app-{i}"), "project": "p", "services": [], "image": "x".repeat(500)}))
            .collect();
        let whole = json!({"counts": {}, "targets": targets, "patches": [{"ids": ["a", "b", "c", "d", "e", "f"]}]});
        let mut v = whole.clone();
        summary(&mut v, &TargetPage::default());
        assert!(v.get("targets").is_none() && v.to_string().len() < 2000, "{v}");
        assert_eq!((&v["targets_total"], &v["patches"][0]["ids_total"]), (&json!(430), &json!(6)));

        let page = |offset| TargetPage { show: true, limit: 20, offset, ..TargetPage::default() };
        let mut v = whole.clone();
        summary(&mut v, &page(400));
        assert_eq!((v["targets"].as_array().unwrap().len(), &v["next_offset"]), (20, &json!(420)));
        assert!(v["targets"][0].get("image").is_none());
        let mut v = whole.clone();
        summary(&mut v, &page(420));
        assert_eq!((v["targets"].as_array().unwrap().len(), v.get("next_offset")), (10, None));
        let mut v = whole;
        summary(&mut v, &TargetPage { query: "APP-42".into(), ..page(0) });
        assert_eq!(v["targets_total"], 11, "app-42 et app-420 à app-429");
    }

    #[test]
    fn versions_are_grouped_and_lists_cut() {
        let cves: Vec<String> = (0..120).map(|i| format!("CVE-{i}")).collect();
        let f = |ver: &str, fixed: &str| json!({"target_id": "a", "package": "vite", "vuln_id": "G", "version": ver, "fixed": fixed, "cves": cves});
        let mut v = json!({"findings": [f("5.0", "5.4"), f("5.1", "5.4"), f("5.1", "5.4"), f("4.0", "")]});
        findings(&mut v);
        let fs = v["findings"].as_array().unwrap();
        assert_eq!(fs.len(), 2);
        assert_eq!(fs[0]["versions"], json!(["5.0", "5.1"]));
        assert_eq!((fs[0]["cves"].as_array().unwrap().len(), &fs[0]["cves_total"]), (5, &json!(120)));
        assert_eq!((&fs[0]["fix_available"], &fs[1]["fix_available"]), (&json!(true), &json!(false)));
        assert!(fs[1].get("versions").is_none());
    }

    #[test]
    fn closed_signals_and_unread_days_are_light() {
        let mut v = json!({"signals": [{"closed": true, "not_me": ["x"]}, {"closed": false, "not_me": ["x"]}]});
        intrusion(&mut v);
        assert_eq!(v["signals"], json!([{"closed": true}, {"closed": false, "not_me": ["x"]}]));

        let whole =
            json!({"open": 3, "days": [{"day": "2026-01-01", "open": -1, "new": 0}, {"day": "2026-01-02", "open": 4}]});
        let mut v = whole.clone();
        history(&mut v, false);
        assert_eq!(v, json!({"open": 3}));
        let mut v = whole;
        history(&mut v, true);
        assert_eq!(v["days"], json!([{"day": "2026-01-01", "new": 0}, {"day": "2026-01-02", "open": 4}]));
    }

    #[test]
    fn settings_come_by_section() {
        let whole = json!({"server": "s", "fields": [{"key": "a.x", "group": "alerts", "value": "1"}, {"key": "s.y", "group": "scan"}], "update": {"latest": "1"}});
        let ask = |s: &str| {
            let mut v = whole.clone();
            settings(&mut v, s).map(|()| v)
        };
        let list = ask("").unwrap();
        assert_eq!(
            list["sections"],
            json!([{"section": "alerts", "keys": ["a.x"]}, {"section": "scan", "keys": ["s.y"]}, {"section": "update"}])
        );
        assert_eq!(
            ask("alerts").unwrap(),
            json!({"server": "s", "fields": [{"key": "a.x", "group": "alerts", "value": "1"}]})
        );
        assert_eq!(ask("s.y").unwrap()["fields"][0]["key"], "s.y");
        assert_eq!(ask("update").unwrap()["update"]["latest"], "1");
        assert_eq!(ask("all").unwrap(), whole);
        assert!(ask("zut").unwrap_err().contains("alerts, scan, update"));
    }
}
