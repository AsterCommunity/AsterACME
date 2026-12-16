//! Account command parsing, selection, offline inspection and network boundaries.
use crate::common::args::{HttpArgs, LocalArgs};

mod args;
mod default;
mod lifecycle;
mod list;
mod register;
mod show;
mod targets;

// Test fixtures use resolved input; rebuild only fields owned by each parser group.
impl From<crate::commands::account::args::AccountArgs> for LocalArgs {
    fn from(args: crate::commands::account::args::AccountArgs) -> Self {
        Self {
            data_dir: args.data_dir,
            json: args.json,
        }
    }
}

impl From<crate::commands::account::args::AccountArgs>
    for crate::commands::account::args::NetworkArgs
{
    fn from(args: crate::commands::account::args::AccountArgs) -> Self {
        Self {
            identity: crate::commands::account::args::NameArgs {
                name: args.name,
                ..crate::commands::account::args::NameArgs::default()
            },
            ca: crate::commands::account::args::CaArgs {
                ca: None,
                ca_directory: args.ca_directory,
            },
            http: HttpArgs {
                user_agent: args.user_agent,
                request_timeout: args.request_timeout,
            },
            local: LocalArgs {
                data_dir: args.data_dir,
                json: args.json,
            },
        }
    }
}

impl From<crate::commands::account::args::AccountArgs>
    for crate::commands::account::args::RegisterArgs
{
    fn from(mut args: crate::commands::account::args::AccountArgs) -> Self {
        let key_algorithm = args.key_algorithm;
        let (yes, accept_terms, auto_accept_new_terms) =
            (args.yes, args.accept_terms, args.auto_accept_new_terms);
        let contact = std::mem::take(&mut args.contact);
        let eab_kid = args.eab_kid.take();
        let eab_key_file = args.eab_key_file.take();
        let network = crate::commands::account::args::NetworkArgs::from(args);
        Self {
            identity: network.identity,
            key_algorithm,
            ca: network.ca,
            http: network.http,
            local: network.local,
            yes,
            accept_terms,
            auto_accept_new_terms,
            contact,
            eab_kid,
            eab_key_file,
            profile: None,
        }
    }
}
