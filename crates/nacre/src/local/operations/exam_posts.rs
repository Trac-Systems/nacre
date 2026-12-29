use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new("exam/posts", crate::local::exam_post::posts);
