// Model the Shared boundary only. Echo every input on either result path.
mod tokio {
    pub mod time {
        pub type Instant = u8;
    }
}

mod redis_transport {
    pub type Request = u8;
    pub struct PreparedScript(pub u8);
    pub type Diagnostics = u8;
    pub type Reply = [u8; 4];
    pub type Error = Reply;

    #[derive(Clone)]
    pub struct Shared {
        pub lost: bool,
        pub tag: u8,
    }

    impl Shared {
        fn respond(&self, input: Reply) -> Result<Reply, Error> {
            if self.lost { Err(input) } else { Ok(input) }
        }

        pub async fn run(&self, request: Request, deadline: u8) -> Result<Reply, Error> {
            self.respond([request, deadline, self.tag, 0])
        }

        pub async fn prepared_script<K: AsRef<[u8]>, A: AsRef<[u8]>>(
            &self,
            script: &PreparedScript,
            keys: &[K],
            arguments: &[A],
            deadline: u8,
        ) -> Result<Reply, Error> {
            self.respond([
                script.0,
                keys[0].as_ref()[0],
                arguments[0].as_ref()[0],
                deadline,
            ])
        }

        pub fn is_lost(&self) -> bool {
            self.lost
        }

        pub fn diagnostics(&self) -> Diagnostics {
            self.tag
        }
    }
}

pub(super) fn trace(input: [u8; 6], lost: bool) -> [bool; 4] {
    let [request, script, key, arg, deadline, tag] = input;
    let mut lane = adapter::BatchedConnection::new(redis_transport::Shared { lost, tag });
    let expected = |value| if lost { Err(value) } else { Ok(value) };
    let prepared = redis_transport::PreparedScript(script);
    [
        super::ready(lane.run(request, deadline)) == expected([request, deadline, tag, 0]),
        super::ready(lane.prepared_script(&prepared, &[[key]], &[[arg]], deadline))
            == expected([script, key, arg, deadline]),
        lane.is_lost() == lost,
        lane.transport_diagnostics() == tag,
    ]
}
