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

//! Tests involving [`zenoh_protocol::network::declare`].

use zenoh_protocol::{
    core::{Bound, Region, WhatAmI, WireExpr},
    network::{
        declare::queryable::ext::QueryableInfoType,
        interest::{InterestMode, InterestOptions},
        Mapping,
    },
};

use super::{
    try_init_tracing_subscriber, Connection, EstablishedConnection, FaceDef, HarnessBuilder,
};

/// Tests that the gateway doesn't propagate tokens to the source router region.
#[test]
fn test_against_invalid_token_propagation_to_source_south_router_region() {
    try_init_tracing_subscriber();

    let n = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::default_south(WhatAmI::Router), Region::Local])
        .build();

    let s = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();

    let s_n = Connection {
        a: &s,
        b: &n,
        a2b: FaceDef::default()
            .mode(WhatAmI::Router)
            .remote_bound(Bound::South),
        b2a: FaceDef::default()
            .mode(WhatAmI::Router)
            .region(Region::default_south(WhatAmI::Router)),
    };

    let mut s_n = s_n.establish();
    s_n.bi_fwd();

    let ss = s.new_session();
    ss.declare_token(None, 1, "k");
    s_n.bi_fwd();

    assert!(s_n.b2a.recorder().tokens().is_empty());
}

/// Same as [`test_against_invalid_token_propagation_to_source_south_router_region`] but for north
/// router regions.
#[test]
fn test_against_invalid_token_propagation_to_source_north_router_region() {
    try_init_tracing_subscriber();

    let r0 = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();
    let r1 = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();

    let r0_r1 = Connection {
        a: &r0,
        b: &r1,
        a2b: FaceDef::default().mode(WhatAmI::Router),
        b2a: FaceDef::default().mode(WhatAmI::Router),
    };

    let mut r0_r1 = r0_r1.establish();
    r0_r1.bi_fwd();

    let r0s = r0.new_session();
    r0s.declare_token(None, 1, "k");
    r0_r1.bi_fwd();

    assert!(r0_r1.b2a.recorder().tokens().is_empty());
}

#[test]
fn test_multiple_gateways_r2r_token_propagation_upstream() {
    try_init_tracing_subscriber();

    let g1 = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::default_south(WhatAmI::Router)])
        .build();
    let g0 = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::default_south(WhatAmI::Router)])
        .build();
    let n = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();
    let s = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();

    let ss = s.new_session();

    let mut n_g1 = Connection {
        a: &n,
        b: &g1,
        a2b: FaceDef::default().mode(WhatAmI::Router),
        b2a: FaceDef::default().mode(WhatAmI::Router),
    }
    .establish();

    let mut n_g0 = Connection {
        a: &n,
        b: &g0,
        a2b: FaceDef::default().mode(WhatAmI::Router),
        b2a: FaceDef::default().mode(WhatAmI::Router),
    }
    .establish();

    let mut s_g1 = Connection {
        a: &s,
        b: &g1,
        a2b: FaceDef::default()
            .mode(WhatAmI::Router)
            .remote_bound(Bound::South),
        b2a: FaceDef::default()
            .mode(WhatAmI::Router)
            .region(Region::default_south(WhatAmI::Router)),
    }
    .establish();

    let mut s_g0 = Connection {
        a: &s,
        a2b: FaceDef::default()
            .mode(WhatAmI::Router)
            .remote_bound(Bound::South),
        b: &g0,
        b2a: FaceDef::default()
            .mode(WhatAmI::Router)
            .region(Region::default_south(WhatAmI::Router)),
    }
    .establish();

    let mut bi_fwd_all = || {
        EstablishedConnection::bi_fwd_many_unbounded([&mut n_g1, &mut n_g0, &mut s_g1, &mut s_g0])
    };

    bi_fwd_all();

    ss.declare_token(None, 1, "k");
    bi_fwd_all();

    // Only one gateway should forward the token
    assert!((n_g0.b2a.recorder().tokens().len() == 1) ^ (n_g1.b2a.recorder().tokens().len() == 1));

    // The token should not be re-propagated downstream
    assert!(s_g0.b2a.recorder().tokens().is_empty());
    assert!(s_g1.b2a.recorder().tokens().is_empty());

    assert!(n_g0.is_bi_complete());
    assert!(n_g1.is_bi_complete());
    assert!(s_g0.is_bi_complete());
    assert!(s_g1.is_bi_complete());
}

#[test]
fn test_multiple_gateways_r2r_token_propagation_downstream() {
    try_init_tracing_subscriber();

    let g1 = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::default_south(WhatAmI::Router)])
        .build();
    let g0 = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::default_south(WhatAmI::Router)])
        .build();
    let n = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();
    let s = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();

    let ns = n.new_session();

    let mut n_g1 = Connection {
        a: &n,
        b: &g1,
        a2b: FaceDef::default().mode(WhatAmI::Router),
        b2a: FaceDef::default().mode(WhatAmI::Router),
    }
    .establish();

    let mut n_g0 = Connection {
        a: &n,
        b: &g0,
        a2b: FaceDef::default().mode(WhatAmI::Router),
        b2a: FaceDef::default().mode(WhatAmI::Router),
    }
    .establish();

    let mut s_g1 = Connection {
        a: &s,
        b: &g1,
        a2b: FaceDef::default()
            .mode(WhatAmI::Router)
            .remote_bound(Bound::South),
        b2a: FaceDef::default()
            .mode(WhatAmI::Router)
            .region(Region::default_south(WhatAmI::Router)),
    }
    .establish();

    let mut s_g0 = Connection {
        a: &s,
        a2b: FaceDef::default()
            .mode(WhatAmI::Router)
            .remote_bound(Bound::South),
        b: &g0,
        b2a: FaceDef::default()
            .mode(WhatAmI::Router)
            .region(Region::default_south(WhatAmI::Router)),
    }
    .establish();

    let mut bi_fwd_all = || {
        EstablishedConnection::bi_fwd_many_unbounded([&mut n_g1, &mut n_g0, &mut s_g1, &mut s_g0])
    };

    bi_fwd_all();

    ns.declare_token(None, 1, "k");
    bi_fwd_all();

    // Only one gateway should forward the token
    assert!((s_g0.b2a.recorder().tokens().len() == 1) ^ (s_g1.b2a.recorder().tokens().len() == 1));

    // The token should not be re-propagated upstream
    assert!(n_g0.b2a.recorder().tokens().is_empty());
    assert!(n_g1.b2a.recorder().tokens().is_empty());

    assert!(n_g0.is_bi_complete());
    assert!(n_g1.is_bi_complete());
    assert!(s_g0.is_bi_complete());
    assert!(s_g1.is_bi_complete());
}

#[test]
fn test_client_token_repropagation() {
    let g = HarnessBuilder::new()
        .mode(WhatAmI::Client)
        .subregions([Region::Local, Region::default_south(WhatAmI::Client)])
        .start_runtime(false)
        .build();

    let s0 = g.new_session();

    let s1 = g.new_face(
        FaceDef::default()
            .region(Region::default_south(WhatAmI::Client))
            .mode(WhatAmI::Client),
    );

    s0.declare_token(None, 1, "k/a");
    s0.declare_token(None, 2, "k/b");

    s1.declare_token(None, 1, "k/b");
    s1.declare_token(None, 2, "k/c");

    let n = g.new_face(FaceDef::default().remote_bound(Bound::South));

    assert_eq!(n.recorder().tokens().len(), 3);
}

/// Tests that queryable declaration doesn't result in undeclaration of its duplicates.
#[test]
fn test_duplicate_queryable_undeclaration() {
    try_init_tracing_subscriber();

    let g = HarnessBuilder::new()
        .mode(WhatAmI::Client)
        .subregions([Region::default_south(WhatAmI::Client)])
        .start_runtime(false)
        .build();

    let c0 = g.new_face(
        FaceDef::default()
            .mode(WhatAmI::Client)
            .region(Region::default_south(WhatAmI::Client)),
    );

    c0.declare_keyexpr(None, 5, "k");

    c0.declare_queryable(
        None,
        1,
        WireExpr {
            scope: 5,
            suffix: "".into(),
            mapping: Mapping::Sender,
        },
        QueryableInfoType::DEFAULT,
    );

    c0.declare_queryable(None, 2, "k", QueryableInfoType::DEFAULT);

    c0.undeclare_queryable(1);

    let c1 = g.new_face(
        FaceDef::default()
            .mode(WhatAmI::Client)
            .region(Region::default_south(WhatAmI::Client)),
    );

    c1.query(1, "k");

    assert_eq!(c0.recorder().requests().len(), 1);
}

#[test]
fn test_router_disconnect_undeclares_subscriber() {
    const KEY_EXPR: &str = "k";

    try_init_tracing_subscriber();

    let r1 = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();
    let r2 = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();

    let r1s = r1.new_session();
    let r2s = r2.new_session();

    let mut r1_r2 = Connection {
        a: &r1,
        b: &r2,
        a2b: FaceDef::default().mode(WhatAmI::Router),
        b2a: FaceDef::default().mode(WhatAmI::Router),
    }
    .establish();
    r1_r2.bi_fwd();

    r2s.interest(
        1,
        InterestMode::Future,
        InterestOptions::SUBSCRIBERS,
        KEY_EXPR,
    );
    r1_r2.bi_fwd();

    r1s.declare_subscriber(None, 1, KEY_EXPR);
    r1_r2.bi_fwd();

    assert_eq!(r2s.recorder().subscribers().len(), 1);
    r2s.recorder().clear();

    r1_r2.disconnect();

    assert_eq!(r2s.recorder().undeclared_subscribers().len(), 1);
}

#[test]
fn test_router_disconnect_undeclares_queryable() {
    const KEY_EXPR: &str = "k";

    try_init_tracing_subscriber();

    let r1 = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();
    let r2 = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();

    let r1s = r1.new_session();
    let r2s = r2.new_session();

    let mut r1_r2 = Connection {
        a: &r1,
        b: &r2,
        a2b: FaceDef::default().mode(WhatAmI::Router),
        b2a: FaceDef::default().mode(WhatAmI::Router),
    }
    .establish();
    r1_r2.bi_fwd();

    r2s.interest(
        1,
        InterestMode::Future,
        InterestOptions::QUERYABLES,
        KEY_EXPR,
    );
    r1_r2.bi_fwd();

    r1s.declare_queryable(None, 1, KEY_EXPR, QueryableInfoType::DEFAULT);
    r1_r2.bi_fwd();

    assert_eq!(r2s.recorder().queryables().len(), 1);
    r2s.recorder().clear();

    r1_r2.disconnect();

    assert_eq!(r2s.recorder().undeclared_queryables().len(), 1);
}

#[test]
fn test_router_disconnect_undeclares_token() {
    const KEY_EXPR: &str = "k";

    try_init_tracing_subscriber();

    let r1 = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();
    let r2 = HarnessBuilder::new()
        .mode(WhatAmI::Router)
        .subregions([Region::Local])
        .build();

    let r1s = r1.new_session();
    let r2s = r2.new_session();

    let mut r1_r2 = Connection {
        a: &r1,
        b: &r2,
        a2b: FaceDef::default().mode(WhatAmI::Router),
        b2a: FaceDef::default().mode(WhatAmI::Router),
    }
    .establish();
    r1_r2.bi_fwd();

    r2s.interest(1, InterestMode::Future, InterestOptions::TOKENS, KEY_EXPR);
    r1_r2.bi_fwd();

    r1s.declare_token(None, 1, KEY_EXPR);
    r1_r2.bi_fwd();

    assert_eq!(r2s.recorder().tokens().len(), 1);
    r2s.recorder().clear();

    r1_r2.disconnect();

    assert_eq!(r2s.recorder().undeclared_tokens().len(), 1);
}

/// ZEN-012: a router must not keep entities sourced by a router it has already removed from its
/// link-state graph.
///
/// Routers A, B, C, D with links A-B, A-C, B-C, B-D and C-D. A declares a token, a subscriber and a
/// queryable, then dies. The messages are delivered in this order:
///
/// 1. B loses its link to A; A stays reachable for B through C.
/// 2. C receives B's link state. In C's tree rooted at A, B is now a child of C, so C sends A's
///    sourced declarations to B (they wait on the C->B link).
/// 3. C loses its link to A and removes A; its link state reaches B first through D.
/// 4. B removes A and undeclares A's entities to its session.
/// 5. C's sourced declarations for A, sent in step 2, reach B.
///
/// Nobody undeclares them again, since every router has already removed A, so B must drop them.
#[test]
fn test_router_drops_sourced_declarations_of_removed_router() {
    use zenoh_transport::TransportPeerEventHandler;

    const KEY_EXPR: &str = "k";

    try_init_tracing_subscriber();

    let router = || {
        HarnessBuilder::new()
            .mode(WhatAmI::Router)
            .subregions([Region::Local])
            .build()
    };
    let (ra, rb, rc, rd) = (router(), router(), router(), router());
    let connect = |a, b| {
        Connection {
            a,
            b,
            a2b: FaceDef::default().mode(WhatAmI::Router),
            b2a: FaceDef::default().mode(WhatAmI::Router),
        }
        .establish()
    };
    let mut a_b = connect(&ra, &rb);
    let mut a_c = connect(&ra, &rc);
    let mut b_c = connect(&rb, &rc);
    let mut b_d = connect(&rb, &rd);
    let mut c_d = connect(&rc, &rd);
    EstablishedConnection::bi_fwd_many_unbounded([
        &mut a_b, &mut a_c, &mut b_c, &mut b_d, &mut c_d,
    ]);

    let as_ = ra.new_session();
    let bs = rb.new_session();

    bs.interest(1, InterestMode::Future, InterestOptions::TOKENS, KEY_EXPR);
    bs.interest(
        3,
        InterestMode::Future,
        InterestOptions::SUBSCRIBERS,
        KEY_EXPR,
    );
    bs.interest(
        4,
        InterestMode::Future,
        InterestOptions::QUERYABLES,
        KEY_EXPR,
    );
    as_.declare_token(None, 1, KEY_EXPR);
    as_.declare_subscriber(None, 1, KEY_EXPR);
    as_.declare_queryable(None, 1, KEY_EXPR, QueryableInfoType::DEFAULT);
    EstablishedConnection::bi_fwd_many_unbounded([
        &mut a_b, &mut a_c, &mut b_c, &mut b_d, &mut c_d,
    ]);

    assert_eq!(bs.recorder().tokens().len(), 1);
    assert_eq!(bs.recorder().subscribers().len(), 1);
    assert_eq!(bs.recorder().queryables().len(), 1);
    bs.recorder().clear();

    // 1. B loses A (A is dead: nothing A sends is forwarded from here on).
    a_b.b2a.demux.as_ref().unwrap().closed();
    // 2. C processes B's link state and sends A's sourced declarations to B.
    let c_to_b = |r: &super::RecordingPrimitives| {
        (
            r.tokens().len(),
            r.subscribers().len(),
            r.queryables().len(),
        )
    };
    let (t, s, q) = c_to_b(b_c.b2a.recorder());
    b_c.fwd();
    assert_eq!(
        c_to_b(b_c.b2a.recorder()),
        (t + 1, s + 1, q + 1),
        "C should have sent A's sourced declarations to B; the ordering this test needs did not occur"
    );
    // 3. C loses A; its link state reaches D, and D relays it to B.
    a_c.b2a.demux.as_ref().unwrap().closed();
    c_d.fwd();
    b_d.rev_fwd();
    // 4. B has removed A and undeclared A's entities.
    assert_eq!(bs.recorder().undeclared_tokens().len(), 1);
    assert_eq!(bs.recorder().undeclared_subscribers().len(), 1);
    assert_eq!(bs.recorder().undeclared_queryables().len(), 1);
    bs.recorder().clear();
    // 5. C's earlier declarations for A reach B, then everything else settles.
    EstablishedConnection::bi_fwd_many_unbounded([&mut b_c, &mut b_d, &mut c_d]);

    assert!(
        bs.recorder().tokens().is_empty(),
        "B redeclared the token of removed router A"
    );
    assert!(
        bs.recorder().subscribers().is_empty(),
        "B redeclared the subscriber of removed router A"
    );
    assert!(
        bs.recorder().queryables().is_empty(),
        "B redeclared the queryable of removed router A"
    );

    // A liveliness get on B returns nothing.
    bs.interest(2, InterestMode::Current, InterestOptions::TOKENS, KEY_EXPR);
    EstablishedConnection::bi_fwd_many_unbounded([&mut b_c, &mut b_d, &mut c_d]);
    assert!(
        bs.recorder().tokens().is_empty(),
        "a liveliness get on B returned the token of removed router A"
    );
}
