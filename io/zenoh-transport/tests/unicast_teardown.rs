//
// Copyright (c) 2026 ZettaScale Technology
//
// This program and the accompanying materials are made available under the
// terms of the Eclipse Public License 2.0 which is available at
// http://www.eclipse.org/legal/epl-2.0, or the Apache License, Version 2.0
// which is available at https://www.apache.org/licenses/LICENSE-2.0.
//
// SPDX-License-Identifier: EPL-2.0 OR Apache-2.0
//
// Contributors:
//   ZettaScale Zenoh Team, <zenoh@zettascale.tech>
//

//! A peer that opens a new transport while the previous transport with the same peer is still
//! being torn down must get a new transport, not have its link refused.
#![cfg(feature = "transport_tcp")]
use std::{
    sync::{mpsc, Arc, Mutex},
    time::Duration,
};

use tokio::sync::oneshot;
use zenoh_core::ztimeout;
use zenoh_link::{EndPoint, Link};
use zenoh_protocol::{
    core::{WhatAmI, ZenohIdProto},
    network::NetworkMessageMut,
};
use zenoh_result::ZResult;
use zenoh_test::get_free_tcp_port;
use zenoh_transport::{
    multicast::TransportMulticast,
    unicast::{test_helpers::make_transport_manager_builder, TransportUnicast},
    TransportEventHandler, TransportManager, TransportMulticastEventHandler, TransportPeer,
    TransportPeerEventHandler,
};

const TIMEOUT: Duration = Duration::from_secs(60);
// Time for the new link to reach the old transport (a few milliseconds on loopback) before
// the test releases the teardown. The open cannot complete before the release whatever this
// value; without the fix the link is refused once the old transport's status lock is free.
const REACH_OLD_TRANSPORT: Duration = Duration::from_secs(1);
const SLEEP: Duration = Duration::from_millis(10);

/// Holds the first `closed()` notification until the test releases it, keeping the transport
/// in the teardown window: closed, but still registered in the manager.
struct HoldFirstClose {
    entered: Mutex<Option<oneshot::Sender<()>>>,
    release: Mutex<Option<mpsc::Receiver<()>>>,
}

impl TransportPeerEventHandler for HoldFirstClose {
    fn handle_message(&self, _msg: NetworkMessageMut) -> ZResult<()> {
        Ok(())
    }
    fn new_link(&self, _link: Link) {}
    fn del_link(&self, _link: Link) {}
    fn closed(&self) {
        if let Some(entered) = self.entered.lock().unwrap().take() {
            let _ = entered.send(());
            if let Some(release) = self.release.lock().unwrap().take() {
                // closed() runs on a Zenoh runtime worker shared with the other manager:
                // let the runtime move its other tasks away while this one waits.
                tokio::task::block_in_place(|| release.recv()).unwrap();
            }
        }
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct Handler(Arc<HoldFirstClose>);

impl TransportEventHandler for Handler {
    fn new_unicast(
        &self,
        _peer: TransportPeer,
        _transport: TransportUnicast,
    ) -> ZResult<Arc<dyn TransportPeerEventHandler>> {
        Ok(self.0.clone())
    }

    fn new_multicast(
        &self,
        _transport: TransportMulticast,
    ) -> ZResult<Arc<dyn TransportMulticastEventHandler>> {
        panic!();
    }
}

fn manager(
    id: u8,
    whatami: WhatAmI,
    handler: Arc<HoldFirstClose>,
    lowlatency: bool,
) -> TransportManager {
    let unicast = make_transport_manager_builder(
        #[cfg(feature = "transport_multilink")]
        1,
        lowlatency,
    );
    TransportManager::builder()
        .whatami(whatami)
        .zid(ZenohIdProto::try_from([id]).unwrap())
        .unicast(unicast)
        .build_test(Arc::new(Handler(handler)))
        .unwrap()
}

async fn transport_with(manager: &TransportManager, zid: ZenohIdProto) -> TransportUnicast {
    ztimeout!(async {
        loop {
            match manager.get_transport_unicast(&zid).await {
                Some(t) => break t,
                None => tokio::time::sleep(SLEEP).await,
            }
        }
    })
}

/// `hold_listener`: hold the teardown on the accepting side (the peer reconnects to it);
/// otherwise hold it on the opening side (it reconnects while its own old transport is closing).
async fn reopen_during_teardown(hold_listener: bool, lowlatency: bool) {
    let endpoint: EndPoint = format!("tcp/127.0.0.1:{}", get_free_tcp_port())
        .parse()
        .unwrap();

    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let held = Arc::new(HoldFirstClose {
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(Some(release_rx)),
    });
    let free = Arc::new(HoldFirstClose {
        entered: Mutex::new(None),
        release: Mutex::new(None),
    });
    let (router_handler, client_handler) = if hold_listener {
        (held, free)
    } else {
        (free, held)
    };

    let router = manager(1, WhatAmI::Router, router_handler, lowlatency);
    let client = manager(2, WhatAmI::Client, client_handler, lowlatency);
    ztimeout!(router.add_listener(endpoint.clone())).unwrap();

    // Open a transport, then close it from the side that does not hold its teardown.
    let c_transport = ztimeout!(client.open_transport_unicast(endpoint.clone())).unwrap();
    let r_transport = transport_with(&router, client.zid()).await;
    if hold_listener {
        ztimeout!(c_transport.close()).unwrap();
    } else {
        ztimeout!(r_transport.close()).unwrap();
    }

    // The holding side is now inside closed(): its old transport is closed but not yet deleted.
    ztimeout!(entered_rx).unwrap();

    let c_client = client.clone();
    let c_endpoint = endpoint.clone();
    let reopen = tokio::spawn(async move { c_client.open_transport_unicast(c_endpoint).await });

    tokio::time::sleep(REACH_OLD_TRANSPORT).await;
    if reopen.is_finished() {
        let res = reopen.await.unwrap();
        panic!("the new transport was settled while the old one was being torn down: {res:?}");
    }

    // Finish the old teardown: the waiting establishment must now create a new transport.
    release_tx.send(()).unwrap();
    let new_transport = ztimeout!(reopen).unwrap().unwrap();
    assert_eq!(new_transport.get_zid().unwrap(), router.zid());
    assert_eq!(new_transport.get_links().unwrap().len(), 1);
    let r_new = transport_with(&router, client.zid()).await;
    assert_eq!(r_new.get_links().unwrap().len(), 1);

    ztimeout!(client.close());
    ztimeout!(router.close());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_unicast_reopen_during_accept_side_teardown() {
    zenoh_util::init_log_from_env_or("error");
    reopen_during_teardown(true, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_unicast_reopen_during_open_side_teardown() {
    zenoh_util::init_log_from_env_or("error");
    reopen_during_teardown(false, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_unicast_lowlatency_reopen_during_accept_side_teardown() {
    zenoh_util::init_log_from_env_or("error");
    reopen_during_teardown(true, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_unicast_lowlatency_reopen_during_open_side_teardown() {
    zenoh_util::init_log_from_env_or("error");
    reopen_during_teardown(false, true).await;
}
