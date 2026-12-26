import { render, screen } from '@testing-library/react'
import { it, expect } from 'vitest'
import { KaeLabsCredit } from './Brand'

it('credits KAE Labs with a safe external link', () => {
  render(<KaeLabsCredit />)
  const link = screen.getByRole('link', { name: 'KAE Labs' })
  expect(link.getAttribute('href')).toBe('https://kaelabs.dev')
  expect(link.getAttribute('rel')).toContain('noopener')
})
