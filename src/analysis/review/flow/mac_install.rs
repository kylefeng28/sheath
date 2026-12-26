//! Simulated image mounts and bundle transfers. A name under /Volumes alone
//! tells us nothing about its origin.
use super::{Context, Output, Value, Walker};
use crate::analysis::{FindingKind, MacInstall, detectors};
use std::path::{Component, Path};

impl Walker<'_> {
    // Follow the base of a path through shell assignment, command substitution
    // and the common grep/cut pipeline. A suffix cannot supply a mount point.
    fn mount_id(&self, operand: &Value, member: bool) -> Option<usize> {
        let path = self.scope.path(&operand.text);
        if Path::new(&path)
            .components()
            .any(|c| c == Component::ParentDir)
        {
            return None;
        }
        if let Some((&id, _)) = self.files.mounts.iter().rev().find(|(_, (point, _))| {
            point.as_ref().is_some_and(|point| {
                point == &path || member && Path::new(&path).starts_with(point)
            })
        }) {
            return Some(id);
        }
        let mut id = operand.origin?;
        for _ in 0..64 {
            if self.files.mounts.contains_key(&id) {
                return Some(id);
            }
            let record = self.plan.provenance.records.get(id)?;
            id = match (record.operation, record.inputs.as_slice()) {
                ("assignment" | "substitution" | "filter" | "pipe", [origin]) => *origin,
                ("concatenate", [base, _]) if member => *base,
                _ => return None,
            };
        }
        None
    }

    // A conditional download can have a symbolic URL. Follow content edges
    // only, never a filename constructed from a remote version string.
    fn downloaded_bundle(&self, app: &Value) -> bool {
        if app.remote() {
            return true;
        }
        let mut pending = app.origin.into_iter().collect::<Vec<_>>();
        for _ in 0..64 {
            let Some(id) = pending.pop() else { break };
            let record = &self.plan.provenance.records[id];
            match record.operation {
                "download" => return true,
                "copy_tree" | "mount_image" | "read_file" | "branch" => {
                    pending.extend(&record.inputs)
                }
                _ => {}
            }
        }
        false
    }

    pub(super) fn mac_install(
        &mut self,
        action: MacInstall<'_>,
        values: &[Value],
        ctx: Context,
    ) -> Output {
        match action {
            MacInstall::Attach { image, point, .. } => {
                let file = self.read_file(&self.scope.path(image));
                let mut mount = Value {
                    source: file.source,
                    possible: ctx.conditional || file.possible,
                    ..Value::unknown("runtime")
                };
                self.plan
                    .provenance
                    .transform(&mut mount, "mount_image", file.origin);
                if let Some(id) = mount.origin {
                    self.plan.link_values(&[id]);
                    let point = point.map(|p| self.scope.path(p));
                    self.files.mounts.insert(id, (point, mount.clone()));
                }
                return Output::data(mount);
            }
            MacInstall::Detach(index) => {
                if let Some(id) = self.mount_id(&values[index], false) {
                    self.files.mounts.remove(&id);
                    self.plan.link_values(&[id]);
                }
            }
            MacInstall::Copy { source, dest } => {
                let operand = &values[source];
                let path = self.scope.path(&operand.text);
                let mount = self
                    .mount_id(operand, true)
                    .and_then(|id| self.files.mounts.get(&id).map(|(_, mount)| mount));
                let original = self.files.get(&path).or(mount);
                let mut copy = Value {
                    source: original.and_then(|v| v.source.clone()),
                    possible: ctx.conditional
                        || operand.symbolic
                        || original.is_some_and(|v| v.possible),
                    sensitive: original.is_some_and(|v| v.sensitive)
                        || detectors::transfer::sensitive(&path),
                    ..Value::unknown("bundle")
                };
                self.plan.provenance.transform(
                    &mut copy,
                    "copy_tree",
                    original.and_then(|v| v.origin),
                );
                self.plan.link_values(copy.origin.as_slice());
                self.files.restore(&self.scope.path(dest), Some(copy));
            }
            MacInstall::Launch(Some(index)) => {
                let path = self.scope.path(&values[index].text);
                if self
                    .files
                    .get(&path)
                    .is_some_and(|v| self.downloaded_bundle(v))
                {
                    if let Some(op) = self.plan.operations.last_mut() {
                        op.findings.push(FindingKind::DownloadExecution);
                    }
                    self.plan.findings.add(detectors::download_execution(false));
                }
            }
            _ => {}
        }
        Output::data(Value::unknown("runtime"))
    }
}
