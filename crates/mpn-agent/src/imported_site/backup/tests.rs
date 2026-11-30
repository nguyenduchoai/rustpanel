use super::tree::{visit, Space};
use std::fs::{self, File};
use std::os::unix::fs::symlink;

struct Scratch(std::path::PathBuf);
impl Scratch {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("mpn-backup-data-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_changed_upload_invalidates_the_transaction_window() {
    let dir = Scratch::new();
    let web = dir.0.join("source");
    fs::create_dir(&web).unwrap();
    fs::write(web.join("photo.jpg"), b"first image").unwrap();
    let mut space = Space::new(&dir.0).unwrap();
    let stage = dir.0.join("stage");
    let before = visit(&mut File::open(&web).unwrap(), Some(&stage), &mut space).unwrap();
    assert_eq!(fs::read(stage.join("photo.jpg")).unwrap(), b"first image");
    assert_eq!(
        before,
        visit(&mut File::open(&web).unwrap(), None, &mut space).unwrap()
    );
    fs::write(web.join("photo.jpg"), b"other image replacement").unwrap();
    assert_ne!(
        before,
        visit(&mut File::open(&web).unwrap(), None, &mut space).unwrap()
    );
}

#[test]
fn links_do_not_become_a_partial_backup() {
    let dir = Scratch::new();
    let web = dir.0.join("source");
    fs::create_dir(&web).unwrap();
    let private = dir.0.join("other-site");
    fs::write(&private, b"separate").unwrap();
    let mut space = Space::new(&dir.0).unwrap();
    symlink(&private, web.join("item")).unwrap();
    assert!(visit(&mut File::open(&web).unwrap(), None, &mut space).is_err());
    fs::remove_file(web.join("item")).unwrap();
    fs::hard_link(&private, web.join("item")).unwrap();
    assert!(visit(&mut File::open(&web).unwrap(), None, &mut space).is_err());
}
