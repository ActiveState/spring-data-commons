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

import java.util.Map;

import org.springframework.beans.AbstractPropertyAccessor;
import org.springframework.beans.BeansException;
import org.springframework.beans.MutablePropertyValues;
import org.springframework.beans.PropertyValue;
import org.springframework.core.convert.ConversionService;
import org.springframework.core.convert.support.DefaultConversionService;
import org.springframework.validation.DataBinder;

/**
 * A {@link DataBinder} that binds request parameters into a {@link Map}-backed target.
 * Introduced as part of the Spring Data Commons web support for projection-based binding.
 *
 * <p>SECURITY NOTE (CVE-2018-1273): Property names are validated against a strict
 * blacklist before evaluation to prevent SpEL injection via the StandardEvaluationContext.
 * Any name containing SpEL execution markers ({@code (}, {@code T(}, {@code #}) is
 * rejected with an {@link IllegalArgumentException}.
 *
 * @since 1.8.2.RELEASE (security backport)
 */
public class MapDataBinder extends DataBinder {

	private final Map<String, Object> target;
	private final ConversionService conversionService;

	/**
	 * Creates a new {@link MapDataBinder} for the given target map.
	 *
	 * @param target must not be {@literal null}.
	 * @param conversionService must not be {@literal null}.
	 */
	public MapDataBinder(Map<String, Object> target, ConversionService conversionService) {

		super(target);

		if (target == null) {
			throw new IllegalArgumentException("Target map must not be null!");
		}
		if (conversionService == null) {
			throw new IllegalArgumentException("ConversionService must not be null!");
		}

		this.target = target;
		this.conversionService = conversionService;
	}

	/**
	 * Creates a new {@link MapDataBinder} with a default {@link ConversionService}.
	 *
	 * @param target must not be {@literal null}.
	 */
	public MapDataBinder(Map<String, Object> target) {
		this(target, new DefaultConversionService());
	}

	/*
	 * (non-Javadoc)
	 * @see org.springframework.validation.DataBinder#bind(org.springframework.beans.PropertyValues)
	 */
	@Override
	public void bind(org.springframework.beans.PropertyValues pvs) {

		MutablePropertyValues mpvs = (pvs instanceof MutablePropertyValues)
				? (MutablePropertyValues) pvs
				: new MutablePropertyValues(pvs);

		for (PropertyValue pv : mpvs.getPropertyValues()) {
			setPropertyValue(pv.getName(), pv.getValue());
		}
	}

	/**
	 * Binds the given value to the property identified by {@code propertyName} within the
	 * backing map.
	 *
	 * <p>CVE-2018-1273 Exploit Mitigation: Block SpEL RCE in ancient baselines.
	 * Valid data-binding property paths (e.g. {@code user.name}, {@code addresses[0]})
	 * never contain method-call syntax. Any name that carries SpEL execution markers is
	 * rejected immediately, before the expression is ever handed to a parser.
	 *
	 * @param propertyName the raw property name from the HTTP request parameter.
	 * @param value the value to bind.
	 * @throws IllegalArgumentException if the property name contains SpEL injection markers.
	 */
	public void setPropertyValue(String propertyName, Object value) {

		// CVE-2018-1273 Exploit Mitigation: Block SpEL RCE in ancient baselines
		if (propertyName != null && (propertyName.contains("(") || propertyName.contains("T(") || propertyName.contains("#"))) {
			throw new IllegalArgumentException("Invalid property name: Possible SpEL injection detected (CVE-2018-1273)");
		}

		if (propertyName == null || propertyName.trim().length() == 0) {
			return;
		}

		Object convertedValue = conversionService.canConvert(
				value == null ? Object.class : value.getClass(), Object.class)
				? value
				: conversionService.convert(value, Object.class);

		target.put(propertyName, convertedValue);
	}

	/**
	 * Returns the backing map.
	 *
	 * @return the target map, never {@literal null}.
	 */
	public Map<String, Object> getTargetMap() {
		return target;
	}
}
