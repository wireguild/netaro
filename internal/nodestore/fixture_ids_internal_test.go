package nodestore

import "uuid"

// Stable UUIDv7s for cross-referenced test fixtures.
var (
	fixtureDID        = uuid.MustParse("018f0000-0000-7000-8000-640000000000")
	fixtureGID        = uuid.MustParse("018f0000-0000-7000-8000-670000000000")
	fixtureGwID       = uuid.MustParse("018f0000-0000-7000-8000-677700000000")
	fixtureListenerID = uuid.MustParse("018f0000-0000-7000-8000-6c69736e6572")
	fixtureProfileID  = uuid.MustParse("018f0000-0000-7000-8000-70726f696c65")
	fixtureUID        = uuid.MustParse("018f0000-0000-7000-8000-750000000000")
	fixtureWgID       = uuid.MustParse("018f0000-0000-7000-8000-776700000000")
)
