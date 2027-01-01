#![forbid(unsafe_code)]

//! The Matter logic technology — a technology of `xmip-core-logic`
//! (ADR-0043, amended 2026-09-10).
//!
//! Matter's Interaction Model names an operation as an endpoint, a cluster and
//! a command, and types the arguments with the cluster's own data model in
//! TLV. An invoke request arrives as TLV; its command path becomes the
//! operation — the cluster's name or hex id as the service, the command's as
//! the name, the endpoint as a parameter — and its command fields become the
//! arguments, still TLV, under `application/vnd.matter.tlv`. A result goes
//! back as a response command carrying fields, or as a success status when it
//! carries none; a fault goes back as a general status, with the cluster's
//! own status where the cluster has one. One invocation is one command: a
//! request carrying several is refused rather than half-read.
//!
//! [`tlv`] is the codec, [`invoke`] the two messages over it. The transport
//! that carries the bytes — the session, the exchange, the protocol opcode
//! this technology names in a `matter-opcode` header — is the node's to give.

pub mod invoke;
mod names;
pub mod tlv;

use std::borrow::Cow;

use invoke::{Answer, CommandData, CommandPath, InvokeRequest, InvokeResponse, Status};
use logic::{
    Arrival, Fault, Header, Invocation, Logic, LogicError, OperationName, Outcome, Reply, Request,
};
use names::{STATUSES, cluster_id, cluster_name, command_id, command_name, parse_id};
use stream::{BaseStream, XmipStream};
use tlv::{Element, Value};
use xcore::XmipStreamId;

/// The media type of TLV bytes: a message, the arguments, a result.
pub const MEDIA_TYPE: &str = "application/vnd.matter.tlv";

/// The header naming the Interaction Model opcode a message travels under.
pub const OPCODE_HEADER: &str = "matter-opcode";
const INVOKE_REQUEST_OPCODE: &str = "8";
const INVOKE_RESPONSE_OPCODE: &str = "9";

/// The Matter technology.
#[derive(Debug)]
pub struct Matter;

fn parameter<'a>(invocation: &'a Invocation, name: &str) -> Option<&'a str> {
    let parameter = invocation.parameters.iter().find(|p| p.name == name)?;
    Some(&parameter.value)
}

/// The command path an invocation names: the operation and its `endpoint`.
fn path_of(invocation: &Invocation) -> Result<CommandPath, LogicError> {
    let endpoint = parameter(invocation, "endpoint")
        .ok_or_else(|| LogicError::new("the invocation names no endpoint"))?;
    let endpoint = endpoint
        .parse()
        .ok()
        .ok_or_else(|| LogicError::new(format!("endpoint {endpoint:?} is not a number")))?;
    let cluster = cluster_id(&invocation.operation.service)?;
    Ok(CommandPath {
        endpoint,
        cluster,
        command: command_id(cluster, &invocation.operation.name)?,
    })
}

fn parameters_of(command: &CommandData, request: &InvokeRequest) -> Vec<Header> {
    let mut parameters = vec![Header::new("endpoint", command.path.endpoint.to_string())];
    if let Some(command_ref) = command.command_ref {
        parameters.push(Header::new("command-ref", command_ref.to_string()));
    }
    if request.timed_request {
        parameters.push(Header::new("timed-request", "true"));
    }
    if request.suppress_response {
        parameters.push(Header::new("suppress-response", "true"));
    }
    parameters
}

/// Command fields as a Stream: the structure's bytes, or none.
fn stream_of(id: XmipStreamId, fields: Option<&Element>) -> XmipStream {
    XmipStream::of(id, None, message(fields.map_or_default(tlv::encode)))
}

/// A Stream as command fields: none when empty, else its TLV structure.
fn fields_of(stream: &XmipStream) -> Result<Option<Element>, LogicError> {
    if stream.is_empty() {
        return Ok(None);
    }
    let fields = tlv::decode(stream.load()?)
        .map_err(|error| LogicError::new(format!("the fields are not TLV: {error}")))?;
    match fields.value {
        Value::Structure(_) => Ok(Some(fields)),
        _ => Err(LogicError::new("the fields are not a TLV structure")),
    }
}

/// A status as the estate's fault: the general status by name or hex, and
/// the cluster status after a slash where there is one.
fn fault_of(status: Status) -> Fault {
    let general: Cow<'_, str> = STATUSES
        .iter()
        .find(|entry| entry.0 == status.general)
        .map_or_else(
            || format!("0x{:02X}", status.general).into(),
            |entry| entry.1.into(),
        );
    let cluster = status
        .cluster
        .map_or_else(String::new, |cluster| format!("/0x{cluster:02X}"));
    Fault {
        message: format!("Matter status {general}{cluster}"),
        code: format!("{general}{cluster}"),
    }
}

fn status_of(fault: &Fault) -> Result<Status, LogicError> {
    let (general, cluster) = fault
        .code
        .split_once('/')
        .map_or((fault.code.as_str(), None), |(g, c)| (g, Some(c)));
    let general = STATUSES
        .iter()
        .find(|entry| entry.1 == general)
        .map(|entry| entry.0)
        .or_else(|| parse_id(general).and_then(|id| u8::try_from(id).ok()))
        .ok_or_else(|| LogicError::new(format!("{general:?} is not a Matter status")))?;
    let cluster = cluster
        .map(|text| {
            parse_id(text)
                .and_then(|id| u8::try_from(id).ok())
                .ok_or_else(|| LogicError::new(format!("{text:?} is not a cluster status")))
        })
        .transpose()?;
    Ok(Status { general, cluster })
}

fn message(bytes: Vec<u8>) -> BaseStream {
    BaseStream::new(bytes, Some(MEDIA_TYPE.into()))
}

fn headers(opcode: &str) -> Vec<Header> {
    vec![
        Header::new("content-type", MEDIA_TYPE),
        Header::new(OPCODE_HEADER, opcode),
    ]
}

impl Logic for Matter {
    fn technology(&self) -> &'static str {
        "matter"
    }

    fn invocation(&self, arrival: &Arrival<'_>) -> Result<Invocation, LogicError> {
        let request = InvokeRequest::decode(arrival.body.load()?)
            .map_err(|error| LogicError::new(format!("not an invoke request: {error}")))?;
        let [command] = request.commands.as_slice() else {
            return Err(LogicError::new(format!(
                "the invoke request names {} commands; one invocation is one command",
                request.commands.len()
            )));
        };
        Ok(Invocation {
            operation: OperationName::new(
                cluster_name(command.path.cluster),
                command_name(command.path.cluster, command.path.command),
            ),
            arguments: XmipStream::of(
                arrival.id,
                None,
                message(command.fields.as_ref().map_or_default(tlv::encode))
                    .with_context_of(arrival.body),
            ),
            parameters: parameters_of(command, &request),
            contract: None,
        })
    }

    fn reply(&self, invocation: &Invocation, outcome: &Outcome) -> Result<Reply, LogicError> {
        let path = path_of(invocation)?;
        let command_ref = parameter(invocation, "command-ref").and_then(|r| r.parse().ok());
        let answer = match outcome {
            Outcome::Result(result) => match fields_of(result)? {
                Some(fields) => Answer::Command(CommandData {
                    path,
                    fields: Some(fields),
                    command_ref,
                }),
                None => Answer::Status {
                    path,
                    status: Status::general(Status::SUCCESS),
                    command_ref,
                },
            },
            Outcome::Fault(fault) => Answer::Status {
                path,
                status: status_of(fault)?,
                command_ref,
            },
        };
        Ok(Reply {
            trailers: Vec::new(),
            headers: headers(INVOKE_RESPONSE_OPCODE),
            body: message(InvokeResponse::of(answer).encode()),
        })
    }

    fn request(&self, invocation: &Invocation) -> Result<Request, LogicError> {
        let path = path_of(invocation)?;
        let mut request = InvokeRequest::of(CommandData {
            path,
            fields: fields_of(&invocation.arguments)?,
            command_ref: parameter(invocation, "command-ref").and_then(|r| r.parse().ok()),
        });
        request.timed_request = parameter(invocation, "timed-request") == Some("true");
        request.suppress_response = parameter(invocation, "suppress-response") == Some("true");
        Ok(Request {
            target: format!(
                "{}/{}/{}",
                path.endpoint,
                cluster_name(path.cluster),
                command_name(path.cluster, path.command)
            ),
            method: "invoke".to_string(),
            headers: headers(INVOKE_REQUEST_OPCODE),
            body: message(request.encode()),
        })
    }

    fn outcome(
        &self,
        _invocation: &Invocation,
        reply: &Reply,
        id: XmipStreamId,
    ) -> Result<Outcome, LogicError> {
        let response = InvokeResponse::decode(reply.body.load()?)
            .map_err(|error| LogicError::new(format!("not an invoke response: {error}")))?;
        let answer = response
            .answers
            .first()
            .ok_or_else(|| LogicError::new("the invoke response answers nothing"))?;
        Ok(match answer {
            Answer::Command(command) => Outcome::Result(stream_of(id, command.fields.as_ref())),
            Answer::Status { status, .. } if status.is_success() => {
                Outcome::Result(stream_of(id, None))
            }
            Answer::Status { status, .. } => Outcome::Fault(fault_of(*status)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use tlv::Tag;

    const ID: XmipStreamId = XmipStreamId::new(1);

    const MOVE_TO_LEVEL: CommandPath = CommandPath {
        endpoint: 1,
        cluster: 0x0008,
        command: 0x00,
    };

    const HELD: &str = "a Stream in memory should be held";
    const ANSWERED: &str = "an answer should be read";

    fn base(bytes: Vec<u8>) -> BaseStream {
        BaseStream::new(bytes, Some(MEDIA_TYPE.into()))
    }

    fn stream(bytes: Vec<u8>) -> XmipStream {
        XmipStream::of(ID, None, base(bytes))
    }

    fn level() -> Element {
        Element::new(
            Tag::Anonymous,
            Value::Structure(vec![Element::context(0, Value::Unsigned(128))]),
        )
    }

    fn invocation_of(body: &BaseStream) -> Invocation {
        let arrival = Arrival {
            id: ID,
            target: "",
            method: "",
            headers: &[],
            body,
        };
        Matter
            .invocation(&arrival)
            .expect("an invoke request should name its command")
    }

    #[test]
    fn an_invoke_request_becomes_endpoint_cluster_and_command_with_tlv_arguments() {
        let mut request = InvokeRequest::of(CommandData {
            path: MOVE_TO_LEVEL,
            fields: Some(level()),
            command_ref: Some(3),
        });
        request.timed_request = true;
        let invocation = invocation_of(&base(request.encode()));
        assert_eq!(
            invocation.operation,
            OperationName::new("LevelControl", "MoveToLevel")
        );
        assert_eq!(
            invocation.arguments.load().expect(HELD),
            tlv::encode(&level())
        );
        assert_eq!(invocation.arguments.media_type(), Some(MEDIA_TYPE));
        assert_eq!(
            invocation.parameters,
            vec![
                Header::new("endpoint", "1"),
                Header::new("command-ref", "3"),
                Header::new("timed-request", "true"),
            ]
        );
        let unknown = InvokeRequest::of(CommandData {
            path: CommandPath {
                endpoint: 0,
                cluster: 0xFC01,
                command: 0x11,
            },
            fields: None,
            command_ref: None,
        });
        let invocation = invocation_of(&base(unknown.encode()));
        assert_eq!(invocation.operation, OperationName::new("0xFC01", "0x11"));
        assert!(invocation.arguments.is_empty());
    }

    #[test]
    fn a_result_goes_back_as_a_command_or_a_success_and_a_fault_as_a_status() {
        let request = InvokeRequest::of(CommandData {
            path: MOVE_TO_LEVEL,
            fields: Some(level()),
            command_ref: None,
        });
        let invocation = invocation_of(&base(request.encode()));
        let answered = |outcome: &Outcome| {
            let reply = Matter
                .reply(&invocation, outcome)
                .expect("an outcome should be written back");
            assert!(reply.headers.contains(&Header::new(OPCODE_HEADER, "9")));
            let response = InvokeResponse::decode(reply.body.load().expect(HELD))
                .expect("the reply should be an invoke response");
            let mut answers = response.answers.into_iter();
            answers.next().expect("the response should hold one answer")
        };
        let fields = answered(&Outcome::Result(stream(tlv::encode(&level()))));
        assert_eq!(
            fields,
            Answer::Command(CommandData {
                path: MOVE_TO_LEVEL,
                fields: Some(level()),
                command_ref: None,
            })
        );
        let success = answered(&Outcome::Result(stream(Vec::new())));
        assert_matches!(success, Answer::Status { status, .. } if status.is_success());
        let general = answered(&Outcome::Fault(Fault {
            code: "UNSUPPORTED_COMMAND".into(),
            message: String::new(),
        }));
        assert_matches!(general, Answer::Status { status, .. } if status.general == 0x81);
        let specific = answered(&Outcome::Fault(Fault {
            code: "FAILURE/0x02".into(),
            message: String::new(),
        }));
        let expected = Status {
            general: Status::FAILURE,
            cluster: Some(2),
        };
        assert_matches!(specific, Answer::Status { status, .. } if status == expected);
        let unknown = Outcome::Fault(Fault {
            code: "TEAPOT".into(),
            message: String::new(),
        });
        assert!(Matter.reply(&invocation, &unknown).is_err());
    }

    #[test]
    fn a_request_and_its_outcome_round_trip_on_the_send_side() {
        let invocation = Invocation {
            operation: OperationName::new("0x0006", "Toggle"),
            arguments: stream(Vec::new()),
            parameters: vec![Header::new("endpoint", "2")],
            contract: None,
        };
        let request = Matter
            .request(&invocation)
            .expect("an invocation should be written as a request");
        assert_eq!(request.target, "2/OnOff/Toggle");
        assert_eq!(request.method, "invoke");
        assert!(request.headers.contains(&Header::new(OPCODE_HEADER, "8")));
        let decoded = InvokeRequest::decode(request.body.load().expect(HELD))
            .expect("the request should be an invoke request");
        assert_eq!(
            decoded.commands,
            vec![CommandData {
                path: CommandPath {
                    endpoint: 2,
                    cluster: 0x0006,
                    command: 0x02,
                },
                fields: None,
                command_ref: None,
            }]
        );
        let reply_of = |answer: Answer| Reply {
            trailers: Vec::new(),
            headers: Vec::new(),
            body: base(InvokeResponse::of(answer).encode()),
        };
        let succeeded = reply_of(Answer::Status {
            path: decoded.commands[0].path,
            status: Status::general(Status::SUCCESS),
            command_ref: None,
        });
        match Matter.outcome(&invocation, &succeeded, ID).expect(ANSWERED) {
            Outcome::Result(result) => assert!(result.is_empty()),
            Outcome::Fault(fault) => panic!("unexpected {fault:?}"),
        }
        let answered = reply_of(Answer::Command(CommandData {
            path: decoded.commands[0].path,
            fields: Some(level()),
            command_ref: None,
        }));
        match Matter.outcome(&invocation, &answered, ID).expect(ANSWERED) {
            Outcome::Result(result) => {
                assert_eq!(result.load().expect(HELD), tlv::encode(&level()));
            }
            Outcome::Fault(fault) => panic!("unexpected {fault:?}"),
        }
        let refused = reply_of(Answer::Status {
            path: decoded.commands[0].path,
            status: Status {
                general: Status::FAILURE,
                cluster: Some(0x02),
            },
            command_ref: None,
        });
        match Matter.outcome(&invocation, &refused, ID).expect(ANSWERED) {
            Outcome::Fault(fault) => assert_eq!(fault.code, "FAILURE/0x02"),
            Outcome::Result(_) => panic!("expected a fault"),
        }
    }

    #[test]
    fn what_is_not_one_command_in_an_invoke_request_is_refused() {
        let garbage = base(vec![0x15, 0x24]);
        let arrival = Arrival {
            id: ID,
            target: "",
            method: "",
            headers: &[],
            body: &garbage,
        };
        let refused = Matter
            .invocation(&arrival)
            .expect_err("bytes that are no invoke request should be refused");
        assert!(refused.to_string().starts_with("not an invoke request"));
        let mut two = InvokeRequest::of(CommandData {
            path: MOVE_TO_LEVEL,
            fields: None,
            command_ref: None,
        });
        two.commands.push(two.commands[0].clone());
        let two = base(two.encode());
        let arrival = Arrival {
            id: ID,
            target: "",
            method: "",
            headers: &[],
            body: &two,
        };
        assert!(Matter.invocation(&arrival).is_err());
        let nameless = Invocation {
            operation: OperationName::new("Kettle", "Boil"),
            arguments: stream(Vec::new()),
            parameters: vec![Header::new("endpoint", "1")],
            contract: None,
        };
        assert!(Matter.request(&nameless).is_err());
        let no_endpoint = Invocation {
            parameters: Vec::new(),
            ..nameless
        };
        assert!(Matter.request(&no_endpoint).is_err());
    }
}
