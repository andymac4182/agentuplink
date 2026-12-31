//! Small catalog command builders over `redis-transport::Request`.

use redis_transport::{Decode, Error, Request, Value};

pub(super) struct Command {
    name: String,
    arguments: Vec<u8>,
    ends: Vec<usize>,
    ignored: bool,
}

impl Command {
    pub(super) fn new(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            arguments: Vec::new(),
            ends: Vec::new(),
            ignored: false,
        }
    }

    pub(super) fn arg(&mut self, argument: impl RedisArguments) -> &mut Self {
        argument.append_to(&mut self.arguments, &mut self.ends);
        self
    }

    pub(super) fn request(&self) -> Request {
        Request::new(&self.name).args(self.argument_slices())
    }

    fn argument_slices(&self) -> impl Iterator<Item = &[u8]> {
        let mut start = 0;
        self.ends.iter().map(move |end| {
            let argument = &self.arguments[start..*end];
            start = *end;
            argument
        })
    }
}

pub(super) fn command(name: &str) -> Command {
    Command::new(name)
}

pub(super) fn pipeline() -> Pipeline {
    Pipeline::new()
}

#[derive(Default)]
pub(super) struct Pipeline {
    commands: Vec<Command>,
    atomic: bool,
}

impl Pipeline {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn cmd(&mut self, name: &str) -> &mut Self {
        self.commands.push(Command::new(name));
        self
    }

    pub(super) fn add_command(&mut self, command: Command) -> &mut Self {
        self.commands.push(command);
        self
    }

    pub(super) fn arg(&mut self, argument: impl RedisArguments) -> &mut Self {
        if let Some(command) = self.commands.last_mut() {
            command.arg(argument);
        }
        self
    }

    pub(super) fn atomic(&mut self) -> &mut Self {
        self.atomic = true;
        self
    }

    #[cfg(test)]
    pub(super) fn ignore(&mut self) -> &mut Self {
        if let Some(command) = self.commands.last_mut() {
            command.ignored = true;
        }
        self
    }

    pub(super) fn is_atomic(&self) -> bool {
        self.atomic
    }

    pub(super) fn request(&self) -> Option<(Request, Vec<bool>)> {
        let mut commands = self.commands.iter();
        let first = commands.next()?;
        let mut request = first.request();
        let mut ignored = Vec::with_capacity(self.commands.len());
        ignored.push(first.ignored);
        for command in commands {
            request = request.and(&command.name).args(command.argument_slices());
            ignored.push(command.ignored);
        }
        Some((request, ignored))
    }

    /// Run this pipeline as one explicit Redis transaction. Callers must use
    /// a dedicated leased connection so WATCH and EXEC stay on the same
    /// physical socket.
    pub(super) fn transaction_request(&self) -> Option<(Request, Vec<bool>)> {
        let mut commands = self.commands.iter();
        let first = commands.next()?;
        let mut request = Request::new("MULTI").and(&first.name);
        request = request.args(first.argument_slices());
        let mut ignored = Vec::with_capacity(self.commands.len());
        ignored.push(first.ignored);
        for command in commands {
            request = request.and(&command.name).args(command.argument_slices());
            ignored.push(command.ignored);
        }
        Some((request.and("EXEC"), ignored))
    }
}

pub(super) trait RedisArguments {
    fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>);
}

fn push_argument(argument: &[u8], arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
    arguments.extend_from_slice(argument);
    ends.push(arguments.len());
}

impl RedisArguments for &str {
    fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
        push_argument(self.as_bytes(), arguments, ends);
    }
}

impl RedisArguments for String {
    fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
        push_argument(self.as_bytes(), arguments, ends);
    }
}

impl RedisArguments for &String {
    fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
        push_argument(self.as_bytes(), arguments, ends);
    }
}

impl RedisArguments for &[u8] {
    fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
        push_argument(self, arguments, ends);
    }
}

impl RedisArguments for Vec<u8> {
    fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
        push_argument(&self, arguments, ends);
    }
}

impl RedisArguments for &Vec<u8> {
    fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
        push_argument(self, arguments, ends);
    }
}

impl<const N: usize> RedisArguments for &[&str; N] {
    fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
        for argument in self {
            push_argument(argument.as_bytes(), arguments, ends);
        }
    }
}

impl<const N: usize> RedisArguments for &[String; N] {
    fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
        for argument in self {
            push_argument(argument.as_bytes(), arguments, ends);
        }
    }
}

impl RedisArguments for &[String] {
    fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
        for argument in self {
            push_argument(argument.as_bytes(), arguments, ends);
        }
    }
}

impl RedisArguments for &Vec<String> {
    fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
        for argument in self {
            push_argument(argument.as_bytes(), arguments, ends);
        }
    }
}

impl RedisArguments for Vec<&String> {
    fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
        for argument in self {
            push_argument(argument.as_bytes(), arguments, ends);
        }
    }
}

macro_rules! integer_argument {
    ($($integer:ty),+ $(,)?) => {
        $(
            impl RedisArguments for $integer {
                fn append_to(self, arguments: &mut Vec<u8>, ends: &mut Vec<usize>) {
                    let encoded = self.to_string();
                    push_argument(encoded.as_bytes(), arguments, ends);
                }
            }
        )+
    };
}

integer_argument!(i8, i16, i32, i64, isize, u8, u16, u32, u64, usize);

pub(super) fn decode<T>(value: Value<'_>) -> Result<T, Error>
where
    T: for<'a> Decode<'a>,
{
    T::decode(value)
}
