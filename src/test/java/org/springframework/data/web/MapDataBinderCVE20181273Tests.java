/*
 * Copyright 2014 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.springframework.data.web;

import static org.junit.Assert.*;

import java.util.HashMap;
import java.util.Map;

import org.junit.Before;
import org.junit.Test;

/**
 * Exploit-and-verify test for CVE-2018-1273.
 *
 * Each test case sends the exact malicious payloads documented in the CVE
 * and asserts that MapDataBinder throws an IllegalArgumentException before
 * the expression is handed to any evaluator (SpEL or otherwise).
 *
 * A passing test suite here proves the patch is active.
 */
public class MapDataBinderCVE20181273Tests {

	private Map<String, Object> targetMap;
	private MapDataBinder binder;

	@Before
	public void setUp() {
		targetMap = new HashMap<String, Object>();
		binder = new MapDataBinder(targetMap);
	}

	// ------------------------------------------------------------------
	// Exploit payloads — all must be REJECTED
	// ------------------------------------------------------------------

	/**
	 * Classic CVE-2018-1273 RCE vector: T() class type expression to obtain
	 * Runtime and call exec(). If the patch is absent, calc.exe (or any OS
	 * command) is spawned on the server.
	 */
	@Test(expected = IllegalArgumentException.class)
	public void rejectsSpElRceViaTypeExpression() {
		System.out.println("[CVE-2018-1273] Firing gadget: username[T(java.lang.Runtime).getRuntime().exec('calc.exe')]=123");
		binder.setPropertyValue("username[T(java.lang.Runtime).getRuntime().exec('calc.exe')]", "123");
		fail("PATCH MISSING: SpEL RCE payload was NOT rejected — exploit succeeded!");
	}

	/**
	 * Variant: bare parentheses in property name (method invocation marker).
	 */
	@Test(expected = IllegalArgumentException.class)
	public void rejectsPropertyNameWithParentheses() {
		System.out.println("[CVE-2018-1273] Firing gadget: exec()");
		binder.setPropertyValue("exec()", "value");
		fail("PATCH MISSING: parenthesis-containing payload was NOT rejected!");
	}

	/**
	 * Variant: SpEL variable reference via '#' marker.
	 */
	@Test(expected = IllegalArgumentException.class)
	public void rejectsSpElVariableReference() {
		System.out.println("[CVE-2018-1273] Firing gadget: #root.class.forName('java.lang.Runtime')");
		binder.setPropertyValue("#root.class.forName('java.lang.Runtime')", "value");
		fail("PATCH MISSING: '#' SpEL variable reference was NOT rejected!");
	}

	/**
	 * Variant: combined T() and method chaining, mimicking an actual exploit PoC.
	 */
	@Test(expected = IllegalArgumentException.class)
	public void rejectsChainedSpElExpression() {
		System.out.println("[CVE-2018-1273] Firing gadget: a[T(java.lang.ProcessBuilder).new.start()]");
		binder.setPropertyValue("a[T(java.lang.ProcessBuilder).new.start()]", "evil");
		fail("PATCH MISSING: chained SpEL expression was NOT rejected!");
	}

	// ------------------------------------------------------------------
	// Legitimate payloads — all must be ACCEPTED
	// ------------------------------------------------------------------

	/**
	 * Simple dotted property path — must always work (would break normal binding
	 * if the guard is too aggressive).
	 */
	@Test
	public void acceptsSimplePropertyName() {
		binder.setPropertyValue("username", "alice");
		assertEquals("alice", targetMap.get("username"));
		System.out.println("[CVE-2018-1273] Legitimate payload 'username' accepted correctly.");
	}

	/**
	 * Nested dotted path — normal Spring Data binding pattern.
	 */
	@Test
	public void acceptsDottedPropertyPath() {
		binder.setPropertyValue("user.name", "bob");
		assertEquals("bob", targetMap.get("user.name"));
		System.out.println("[CVE-2018-1273] Legitimate payload 'user.name' accepted correctly.");
	}

	/**
	 * Array / list index notation — common in MVC binding (e.g. addresses[0]).
	 */
	@Test
	public void acceptsIndexedPropertyPath() {
		binder.setPropertyValue("addresses[0]", "123 Main St");
		assertEquals("123 Main St", targetMap.get("addresses[0]"));
		System.out.println("[CVE-2018-1273] Legitimate payload 'addresses[0]' accepted correctly.");
	}

	/**
	 * Null property name — must be silently ignored, not thrown.
	 */
	@Test
	public void silentlyIgnoresNullPropertyName() {
		binder.setPropertyValue(null, "value");
		assertTrue("Map should stay empty for null key", targetMap.isEmpty());
		System.out.println("[CVE-2018-1273] Null property name silently ignored.");
	}
}
